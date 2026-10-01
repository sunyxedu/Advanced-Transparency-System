use super::*;
use crate::{online_cutoff, ready_cover, verify_extension, verify_history, verify_interval};

fn context(base_height: u32) -> LogContext {
    LogContext { log_id: [61; 32], profile_id: [79; 32], base_height }
}

fn record(position: usize, pattern: usize) -> SourceRecord {
    let label = match pattern { 0 => 5, 1 => position, _ => (position * 13 + position / 3) % 17 };
    let mut key = [0; 32];
    key[..8].copy_from_slice(&(label as u64).to_be_bytes());
    let mut payload = Vec::with_capacity(position % 31 + 47);
    payload.extend((0..position % 31).map(|offset| (position ^ offset) as u8));
    SourceRecord { key, payload }
}

fn check_queries(archive: &ScheduledArchive, reference: &ChronicleArchive, count: usize, key: &CatalogKey) {
    let checkpoint = archive.checkpoint(count).unwrap();
    assert_eq!(checkpoint, reference.checkpoint(count).unwrap());
    assert_eq!(archive.root_vector(count).unwrap(), reference.root_vector(count).unwrap());
    let proof = archive.prove_history(count, key).unwrap();
    assert_eq!(proof, reference.prove_history(count, key).unwrap());
    assert!(verify_history(&archive.context(), &checkpoint, key, &proof.proof));
    for interval in ready_cover(count, archive.context().base_height).unwrap() {
        let proof = archive.prove_interval(count, interval).unwrap();
        assert_eq!(proof, reference.prove_interval(count, interval).unwrap());
        assert!(verify_interval(&archive.context(), &checkpoint, interval, &proof));
    }
}

#[test]
fn linear_scheduled_archives_preserve_original_roots_with_linear_helper_budgets() {
    let mut historical_checks = 0;
    let mut stopped_with_pending = 0;
    for k in [1, 2, 4] {
        let layout = ArchiveLayout::linear(k).unwrap();
        for base in [0, 2] {
            for pattern in 0..3 {
                let mut archive = ScheduledArchive::with_layout(context(base), layout).unwrap();
                let mut reference = ChronicleArchive::new(context(base)).unwrap();
                assert_eq!(archive.layout(), layout);
                for position in 0..513 {
                    let input = record(position, pattern);
                    reference.append_reference(input.clone()).unwrap();
                    let tick = archive.append(input).unwrap();
                    let count = position + 1;
                    let top = count.ilog2();
                    assert!(tick.job_steps as u128 <= tick.job_steps_bound);
                    let unit = ((2 * INTERVAL_STEP_FACTOR) as u128) << base;
                    assert_eq!(tick.job_steps_bound,
                        unit * (0..=top).map(|h| layout.weight(h) as u128).sum::<u128>());
                    assert!(tick.job_steps_bound <= unit * (1 + 3 * top) as u128);
                    assert_eq!(archive.checkpoint(count).unwrap(), reference.checkpoint(count).unwrap());
                    assert!(archive.work().peak_queue_len <= 4);
                    assert_eq!(archive.work().job_steps, archive.core.construction_work().steps + archive.pending_steps());
                    if count % 61 == 0 || count == 513 {
                        let before = archive.work();
                        let pending = archive.pending_steps();
                        let memory = archive.memory();
                        let active_size: usize = archive.levels.iter().filter_map(|level| level.active.as_ref())
                            .map(|job| job.interval().size()).sum();
                        let queued: usize = archive.levels.iter().flat_map(|level| level.ready.slots.iter().flatten())
                            .map(|run| run.sorted.len()).sum();
                        assert!(active_size < 2 * count);
                        assert!(queued < 8 * count);
                        assert!(memory.active_job_heap_bytes <= 512 * active_size + 4096 * archive.pending_jobs());
                        for old in [0, count / 3, count.saturating_sub(1), count] {
                            let key = record(old.saturating_sub(1), pattern).key;
                            let proof = archive.prove_history(old, &key).unwrap();
                            assert_eq!(proof.proof, reference.prove_history(old, &key).unwrap().proof);
                            assert!(verify_history(&context(base), &archive.checkpoint(old).unwrap(), &key, &proof.proof));
                        }
                        assert_eq!(archive.work(), before);
                        assert_eq!(archive.pending_steps(), pending);
                        assert_eq!(archive.memory(), memory);
                        stopped_with_pending += usize::from(archive.pending_jobs() != 0);
                    }
                }
                let count = archive.len();
                let mut catalog_budget = 0;
                for height in 0..=count.ilog2() {
                    let size = 1usize << height;
                    for index in 0..count / size {
                        let end = (index + 1) * size;
                        let cutoff = (usize::BITS - end.leading_zeros()) as usize;
                        catalog_budget += 1 + 4 * size / cutoff;
                        if let Some(catalog) = archive.core.catalogs.catalog(height, index) {
                            assert_eq!(catalog.cutoff(), cutoff);
                            assert!(catalog.retained_nodes() <= 1 + 4 * catalog.distinct() / cutoff);
                            assert_eq!(catalog.root(), reference.catalogs().catalog(height, index).unwrap().root());
                        }
                    }
                }
                assert!(archive.core.catalogs.retained_catalog_nodes() <= catalog_budget);
                let routing = &archive.core.catalogs.values.groups.routing;
                assert!(routing.routing_payload_bits() <= 48 * count * (k as usize + 3) * count.ilog2() as usize);
                for old in 0..=count {
                    assert_eq!(archive.checkpoint(old).unwrap(), reference.checkpoint(old).unwrap());
                    for key in [record(old.saturating_sub(1), pattern).key, [255; 32]] {
                        let proof = archive.prove_history(old, &key).unwrap();
                        assert_eq!(proof.proof, reference.prove_history(old, &key).unwrap().proof);
                        assert!(verify_history(&context(base), &archive.checkpoint(old).unwrap(), &key, &proof.proof));
                        historical_checks += 1;
                    }
                    let extension = archive.prove_extension(old, count).unwrap();
                    assert_eq!(extension, reference.prove_extension(old, count).unwrap());
                    assert!(verify_extension(&context(base), &archive.checkpoint(old).unwrap(),
                        &archive.checkpoint(count).unwrap(), &extension));
                }
            }
        }
    }
    assert_eq!(historical_checks, 18_504);
    assert!(stopped_with_pending > 0);
}

#[test]
fn scheduled_append_meets_deadlines_and_preserves_stopped_stream_queries() {
    let mut pending_stops = 0;
    let mut completed_checks = 0;
    for base in [0, 1, 2, 4, usize::BITS - 1] {
        for pattern in 0..3 {
            let mut archive = ScheduledArchive::new(context(base)).unwrap();
            let mut reference = ChronicleArchive::new(context(base)).unwrap();
            check_queries(&archive, &reference, 0, &[0; 32]);
            for position in 0..513 {
                let input = record(position, pattern);
                let query = input.key;
                let payload_len = input.payload.len();
                reference.append_reference(input.clone()).unwrap();
                let tick = archive.append(input).unwrap();
                let count = position + 1;
                let top = count.ilog2();
                assert_eq!(tick.count, count);
                assert_eq!(tick.source_record_bytes, 55 + payload_len);
                assert_eq!(tick.height_visits, top as usize + 1);
                assert!(tick.job_steps as u128 <= tick.job_steps_bound);
                assert!(tick.setup.heights <= 1);
                assert!(tick.level_descriptor_bytes_bound <= (top as usize + 1) * std::mem::size_of::<Level>());
                assert_eq!(archive.checkpoint(count).unwrap(), reference.checkpoint(count).unwrap());
                let work = archive.work();
                assert_eq!(work.source_appends, count);
                assert_eq!(work.jobs_started - work.jobs_completed, archive.pending_jobs());
                assert_eq!(work.queue_pushes, work.jobs_completed);
                assert_eq!(work.queue_pops, 2 * (work.jobs_started - count));
                assert_eq!(work.job_steps, archive.core.construction_work().steps + archive.pending_steps());
                assert!(work.peak_queue_len <= 4);
                let mut queued_records = 0;
                let mut active_size = 0;
                for (height, level) in archive.levels.iter().enumerate() {
                    assert!(level.ready.len <= 4);
                    for run in level.ready.slots.iter().flatten() {
                        assert_eq!(run.interval.height() as usize, height);
                        assert_eq!(run.sorted.len(), 1usize << height);
                        queued_records += run.sorted.len();
                    }
                    if let Some(job) = &level.active {
                        assert!(job.interval().ready_at(base).unwrap() > count);
                        active_size += job.interval().size();
                    }
                    for index in 0..count >> height {
                        let interval = Interval::new(index << height, height as u32).unwrap();
                        if interval.ready(count, base) { assert!(archive.core.node(interval).is_ok()); }
                        if let Ok(actual) = archive.core.node(interval) {
                            assert_eq!(actual.digest, reference.node(interval).unwrap().digest);
                            let catalog = archive.core.catalogs.catalog(height as u32, index).unwrap();
                            assert_eq!(catalog.cutoff(), online_cutoff(interval.end()));
                            completed_checks += 1;
                        }
                    }
                }
                assert!(queued_records < 8 * count);
                assert!(active_size < 2 * count);
                assert!(archive.core.catalogs.values.groups.routing.cover.iter().all(Option::is_none));
                assert!(archive.core.catalogs.values.groups.state.cover.iter().all(Vec::is_empty));

                // Queries must not advance jobs, including when input stops in
                // the middle of a service window. Compare original old roots.
                if count <= 16 || count % 37 == 0 || count == 513 {
                    let before_work = archive.work();
                    let before_steps = archive.pending_steps();
                    let memory = archive.memory();
                    assert!(memory.active_job_heap_bytes <= 512 * active_size + 4096 * archive.pending_jobs());
                    assert!(memory.queued_run_heap_bytes <= queued_records
                        * (std::mem::size_of::<usize>() + std::mem::size_of::<crate::GroupRef>()));
                    assert_eq!(memory.level_heap_bytes, archive.levels.capacity() * std::mem::size_of::<Level>());
                    assert!(memory.total_heap_bytes() >= memory.archive_heap_bytes);
                    check_queries(&archive, &reference, count, &query);
                    check_queries(&archive, &reference, count, &[255; 32]);
                    for old_count in [0, count / 3, count / 2, count.saturating_sub(1), count] {
                        let old_key = record(old_count.saturating_sub(1), pattern).key;
                        check_queries(&archive, &reference, old_count, &old_key);
                        let extension = archive.prove_extension(old_count, count).unwrap();
                        assert_eq!(extension, reference.prove_extension(old_count, count).unwrap());
                        assert!(verify_extension(&context(base), &archive.checkpoint(old_count).unwrap(),
                            &archive.checkpoint(count).unwrap(), &extension));
                    }
                    assert_eq!(archive.work(), before_work);
                    assert_eq!(archive.pending_steps(), before_steps);
                    assert_eq!(archive.memory(), memory);
                    pending_stops += usize::from(archive.pending_jobs() != 0);
                }
            }
            assert_eq!(archive.is_empty(), false);
            assert_eq!(archive.context(), context(base));
            assert_eq!(archive.core.setup_work().heights, 10);
            assert_eq!(archive.work().jobs_completed, archive.core.construction_work().intervals);
        }
    }
    assert!(pending_stops > 0);
    assert!(completed_checks > 1_000_000);
}

#[test]
fn scheduler_releases_and_quotas_cover_native_boundary_intervals() {
    for base in [0, 1, 3, 7, usize::BITS - 1] {
        for height in 1..usize::BITS {
            let size = 1usize << height;
            let last_index = usize::MAX / size - 1;
            let mut indices = vec![0, last_index / 2, last_index];
            indices.sort_unstable();
            indices.dedup();
            for index in indices {
                let interval = Interval::new(index * size, height).unwrap();
                let end = interval.end() as u128;
                let deadline = end + if height <= base { 0 } else { (size as u128) >> base };
                let first = if height <= base { end } else { end + ((size as u128) >> (base + 1)) + 1 };
                if deadline > usize::MAX as u128 {
                    assert!(interval.ready_at(base).is_none());
                    if first <= usize::MAX as u128 { assert_ne!(released(first as usize, base, height), Some(interval)); }
                    continue;
                }
                assert_eq!(interval.ready_at(base), Some(deadline as usize));
                assert_eq!(released(first as usize, base, height), Some(interval));
                assert_ne!(released(first as usize - 1, base, height), Some(interval));
                if first < usize::MAX as u128 { assert_ne!(released(first as usize + 1, base, height), Some(interval)); }
                let ticks = deadline - first + 1;
                for layout in [ArchiveLayout::Fast, ArchiveLayout::linear(1).unwrap(),
                    ArchiveLayout::linear(2).unwrap(), ArchiveLayout::linear(4).unwrap()] {
                    let raw_quota = (((2 * INTERVAL_STEP_FACTOR) as u128) << base) * layout.weight(height) as u128;
                    assert!(ticks * raw_quota >= INTERVAL_STEP_FACTOR as u128 * size as u128 * layout.weight(height) as u128);
                    assert_eq!(quota(base, height, layout), raw_quota.min(usize::MAX as u128) as usize);
                }
                let child_count = if height <= base { first } else { first - 1 };
                for child in interval.children().unwrap() { assert!(child.ready(child_count as usize, base)); }
            }
        }
        for top in 0..usize::BITS {
            assert_eq!((0..=top).map(|h| ArchiveLayout::Fast.weight(h)).sum::<usize>(), (1 + 2 * top - top.count_ones()) as usize);
        }
    }
}

#[test]
fn four_run_slots_cover_early_completion_and_overflowing_parent_deadlines() {
    // Count all jobs that could already have finished, by allowing completion
    // on their first service tick. This also counts the exact parent starts.
    // Use a wider independent expression, including unrepresentable deadlines.
    fn started(count: u128, base: u32, height: u32) -> u128 {
        if height >= usize::BITS { return 0; }
        let size = 1u128 << height;
        let delay = if height <= base { 0 } else { size >> base };
        let offset = if height <= base { 0 } else { delay / 2 + 1 };
        (count.saturating_sub(offset) / size).min((usize::MAX as u128 - delay) / size)
    }
    let limit = usize::MAX as u128;
    for base in [0, 1, 3, 7, usize::BITS - 1] {
        for height in 0..usize::BITS {
            let size = 1u128 << height;
            let mut counts: Vec<_> = (0..257).map(|value| value as u128).collect();
            for multiple in 0..=8 {
                let anchor = size * multiple;
                for offset in 0..=8 {
                    counts.extend([anchor + offset, anchor.saturating_sub(offset),
                        limit.saturating_sub(anchor).saturating_sub(offset)]);
                }
            }
            for count in counts.into_iter().filter(|&count| count <= limit) {
                let completed = started(count, base, height);
                let parents = started(count, base, height + 1);
                let previous_parents = started(count.saturating_sub(1), base, height + 1);
                assert!(completed >= 2 * parents);
                assert!(completed - 2 * parents <= 3);
                assert!(completed - 2 * previous_parents <= 4);
            }
        }
    }
}

#[test]
fn scheduled_queries_reject_future_and_unready_roots_without_finishing_jobs() {
    assert!(matches!(ScheduledArchive::new(context(usize::BITS)), Err(GeometryError::InvalidBaseHeight)));
    let mut archive = ScheduledArchive::new(context(0)).unwrap();
    assert!(archive.is_empty());
    assert_eq!(archive.memory(), ScheduledMemory::default());
    for position in 0..19 { archive.append(record(position, 2)).unwrap(); }
    let before = (archive.work(), archive.pending_steps(), archive.memory());
    assert_eq!(archive.checkpoint(20), Err(ChronicleError::UnknownCheckpoint));
    assert_eq!(archive.root_vector(20), Err(ChronicleError::UnknownCheckpoint));
    assert_eq!(archive.prove_history(20, &[0; 32]), Err(ChronicleError::UnknownCheckpoint));
    assert_eq!(archive.prove_extension(0, 20), Err(ChronicleError::UnknownCheckpoint));
    assert_eq!(archive.prove_extension(19, 18), Err(ChronicleError::Geometry(GeometryError::InvalidRange)));
    assert_eq!(archive.prove_interval(19, Interval::new(0, 4).unwrap()), Err(ChronicleError::UnreadyInterval));
    assert_eq!((archive.work(), archive.pending_steps(), archive.memory()), before);
}
