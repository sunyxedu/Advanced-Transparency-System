use super::*;
use crate::{CatalogKey, LogContext, verify_history};

fn context(base_height: u32) -> LogContext {
    LogContext { log_id: [31; 32], profile_id: [43; 32], base_height }
}

fn record(position: usize, pattern: usize) -> SourceRecord {
    let label = match pattern { 0 => 5, 1 => position, _ => (position * 13 + position / 3) % 7 };
    let mut key = [0; 32];
    key[..8].copy_from_slice(&(label as u64).to_be_bytes());
    SourceRecord { key, payload: (0..position % 73).map(|offset| (position ^ offset) as u8).collect() }
}

fn descriptor_width(core: &ChronicleArchive) -> usize {
    use std::mem::size_of_val;
    let values = &core.catalogs.values;
    let grouped = &values.groups;
    let routing = &grouped.routing;
    [size_of_val(&routing.cover[0]), size_of_val(&routing.planes[0]), size_of_val(&routing.groups[0]),
        size_of_val(&grouped.state.cover[0]), size_of_val(&grouped.state.branches[0]), size_of_val(&grouped.state.directories[0]),
        size_of_val(&values.branch_hashes[0]), size_of_val(&core.catalogs.catalogs[0]), size_of_val(&core.nodes[0])].into_iter().sum()
}

fn drive(core: &mut ChronicleArchive, reference: &ChronicleArchive, mut job: IntervalJob,
    old_count: usize, query: &CatalogKey, single_step: bool, stages: &mut [bool; 16]) -> RunPair {
    let checkpoint = reference.checkpoint(old_count).unwrap();
    let old_proof = reference.prove_history(old_count, query).unwrap().proof;
    let interval = job.interval();
    let mut round = 0;
    while !job.is_complete() {
        stages[job.stage() as usize] = true;
        let budget = if single_step { 1 } else { [0, 1, 7, 19, 64][round % 5] };
        let before = job.work();
        let consumed = job.advance(core, budget).unwrap();
        let after = job.work();
        assert!(consumed <= budget);
        assert_eq!(after.steps - before.steps, consumed);
        assert_eq!(after.transitions - before.transitions + after.routing_steps - before.routing_steps
            + after.group_steps - before.group_steps + after.value_steps - before.value_steps
            + after.catalog_steps - before.catalog_steps, consumed);
        assert!(after.header_publications - before.header_publications <= consumed);
        assert!(after.chronicle_hashes - before.chronicle_hashes <= consumed);
        assert!(job.heap_bytes() <= 512 * interval.size() + 4096);
        assert_eq!(core.checkpoint(old_count).unwrap(), checkpoint);
        assert_eq!(core.prove_history(old_count, query).unwrap().proof, old_proof);
        if matches!(job.stage(), IntervalStage::Return | IntervalStage::Complete) {
            assert_eq!(core.node(interval).unwrap().digest, reference.node(interval).unwrap().digest);
        } else {
            assert!(matches!(core.node(interval), Err(ChronicleError::UnknownInterval)));
        }
        round += 1;
    }
    stages[IntervalStage::Complete as usize] = true;
    let before = core.construction_work();
    assert_eq!(job.advance(core, usize::MAX).unwrap(), 0);
    assert_eq!(core.construction_work(), before);
    let work = job.work();
    assert_eq!(work.intervals, 1);
    assert_eq!(work.transitions, if interval.height() == 0 { 6 } else { 10 });
    assert_eq!(work.header_publications, if interval.height() == 0 { 2 } else { 4 });
    assert_eq!(work.chronicle_hashes, 1);
    assert!(work.steps <= INTERVAL_STEP_FACTOR * interval.size() * job.weight());
    let run = job.finish().unwrap();
    let mut expected: Vec<_> = (interval.start()..interval.end()).collect();
    expected.sort_by_key(|&position| (core.catalogs.values.record(position).unwrap().key, position));
    assert_eq!(run.sorted, expected);
    assert_eq!(run.groups.len(), core.catalogs.values.groups.routing().group_count(interval.height(), interval.index()).unwrap());
    for (rank, &reference) in run.groups.iter().enumerate() {
        assert_eq!(core.catalogs.values.groups.locate_group(interval.height(), interval.index(), rank).unwrap().reference, reference);
    }
    run
}

#[test]
fn complete_interval_controller_preserves_old_proofs_at_every_pause() {
    let mut stages = [false; 16];
    let mut completed = 0;
    for base in [0, 1, 3] {
        for pattern in 0..3 {
            for single_step in [true, false] {
                let mut core = ChronicleArchive::new(context(base)).unwrap();
                let mut reference = ChronicleArchive::new(context(base)).unwrap();
                let mut cover: Vec<Option<RunPair>> = Vec::new();
                for position in 0..33 {
                    let input = record(position, pattern);
                    let query = input.key;
                    reference.append_reference(input.clone()).unwrap();
                    let before_setup = core.setup_work();
                    let leaf = ingest(&mut core, input).unwrap();
                    let after_setup = core.setup_work();
                    assert!(after_setup.heights - before_setup.heights <= 1);
                    let top = core.len().ilog2();
                    let layouts = after_setup.rank_layouts - before_setup.rank_layouts;
                    assert!(after_setup.descriptor_bytes_bound - before_setup.descriptor_bytes_bound
                        <= descriptor_width(&core) * (top as usize + 1) + layouts * std::mem::size_of::<RankPlane>());
                    let mut job = IntervalJob::leaf(leaf, core.layout()).unwrap();
                    loop {
                        let run = drive(&mut core, &reference, job, position, &query, single_step, &mut stages);
                        completed += 1;
                        let height = run.interval.height() as usize;
                        cover.resize_with(cover.len().max(height + 1), || None);
                        if let Some(left) = cover[height].take() { job = IntervalJob::parent(left, run, core.layout()).unwrap(); }
                        else { cover[height] = Some(run); break; }
                    }
                    assert_eq!(core.checkpoint(position + 1).unwrap(), reference.checkpoint(position + 1).unwrap());
                    let proof = core.prove_history(position + 1, &query).unwrap();
                    assert!(verify_history(&context(base), &core.checkpoint(position + 1).unwrap(), &query, &proof.proof));
                    assert_eq!(proof, reference.prove_history(position + 1, &query).unwrap());
                    assert_eq!(core.setup_work().heights, top as usize + 1);
                    assert_eq!(core.setup_work().rank_layouts, (2 * top - top.count_ones()) as usize);
                }
                let work = core.construction_work();
                let values = &core.catalogs.values;
                assert_eq!(work.steps, work.transitions + work.routing_steps + work.group_steps + work.value_steps + work.catalog_steps);
                assert_eq!(work.routing_steps, values.groups.routing.work.interval_body_steps);
                assert_eq!(work.group_steps, values.groups.work().interval_body_steps);
                assert_eq!(work.value_steps, values.work().interval_body_steps);
                assert_eq!(work.catalog_steps, core.catalogs.work().build_body_steps);
                assert_eq!(work.intervals, core.retained_chronicle_nodes());
                assert_eq!(work.chronicle_hashes, work.intervals);
                assert_eq!(work.transitions, 6 * core.len() + 10 * (work.intervals - core.len()));
                assert_eq!(work.header_publications, 2 * core.len() + 4 * (work.intervals - core.len()));
            }
        }
    }
    assert_eq!(completed, 1152);
    assert!(stages[..IntervalStage::Failed as usize].iter().all(|&seen| seen));
}

fn prepared_parent() -> (ChronicleArchive, RunPair, RunPair) {
    let mut core = ChronicleArchive::new(context(0)).unwrap();
    let mut leaves = Vec::new();
    for position in 0..2 {
        let run = ingest(&mut core, record(position, 0)).unwrap();
        let mut leaf = IntervalJob::leaf(run, core.layout()).unwrap();
        leaf.advance(&mut core, usize::MAX).unwrap();
        leaves.push(leaf.finish().unwrap());
    }
    let right = leaves.pop().unwrap();
    let left = leaves.pop().unwrap();
    (core, left, right)
}

#[test]
fn linear_interval_controllers_keep_old_proofs_at_every_paused_stage() {
    let mut stages = [false; 16];
    let mut completed = 0;
    for k in [1, 2] {
        let mut core = ChronicleArchive::with_layout(context(1), ArchiveLayout::linear(k).unwrap()).unwrap();
        let mut reference = ChronicleArchive::new(context(1)).unwrap();
        let mut cover: Vec<Option<RunPair>> = Vec::new();
        for position in 0..65 {
            let input = record(position, 2);
            let query = input.key;
            reference.append_reference(input.clone()).unwrap();
            let leaf = ingest(&mut core, input).unwrap();
            let mut job = IntervalJob::leaf(leaf, core.layout()).unwrap();
            loop {
                let run = drive(&mut core, &reference, job, position, &query, true, &mut stages);
                completed += 1;
                let height = run.interval.height() as usize;
                cover.resize_with(cover.len().max(height + 1), || None);
                if let Some(left) = cover[height].take() {
                    job = IntervalJob::parent(left, run, core.layout()).unwrap();
                } else { cover[height] = Some(run); break; }
            }
            assert_eq!(core.checkpoint(position + 1).unwrap(), reference.checkpoint(position + 1).unwrap());
        }
    }
    assert_eq!(completed, 256);
    assert!(stages[..IntervalStage::Failed as usize].iter().all(|&seen| seen));
}

#[test]
fn interval_controller_rejects_incomplete_children_shapes_and_results() {
    let (core, left, right) = prepared_parent();
    assert!(matches!(IntervalJob::parent(right.clone(), left.clone(), core.layout()), Err(ChronicleError::Geometry(_))));
    let mut malformed = left.clone();
    malformed.groups.clear();
    assert!(matches!(IntervalJob::leaf(malformed, core.layout()), Err(ChronicleError::Geometry(_))));
    for stage in [IntervalStage::BeginRouting, IntervalStage::Routing, IntervalStage::FinishRouting,
        IntervalStage::BeginGroups, IntervalStage::Groups, IntervalStage::FinishGroups,
        IntervalStage::BeginValues, IntervalStage::Values, IntervalStage::FinishValues,
        IntervalStage::BeginCatalog, IntervalStage::Catalog, IntervalStage::FinishCatalog,
        IntervalStage::Chronicle, IntervalStage::Return] {
        let mut current = core.clone();
        let mut job = IntervalJob::parent(left.clone(), right.clone(), core.layout()).unwrap();
        while job.stage() != stage {
            assert!(!job.is_complete());
            job.advance(&mut current, 1).unwrap();
        }
        let before = job.work();
        assert_eq!(job.advance(&mut current, 0).unwrap(), 0);
        assert_eq!(job.work(), before);
        assert!(matches!(job.finish(), Err(ChronicleError::Archive(ArchiveError::Routing(BuildError::IncompleteBuild)))));
    }
    let mut unpublished = ChronicleArchive::new(context(0)).unwrap();
    let left = ingest(&mut unpublished, record(0, 0)).unwrap();
    let right = ingest(&mut unpublished, record(1, 0)).unwrap();
    let mut job = IntervalJob::parent(left, right, core.layout()).unwrap();
    assert_eq!(job.advance(&mut unpublished, 1), Err(ChronicleError::UnknownInterval));
    assert_eq!(job.stage(), IntervalStage::Failed);
    assert_eq!(job.advance(&mut unpublished, 0), Err(ChronicleError::UnknownInterval));
    assert!(matches!(job.finish(), Err(ChronicleError::UnknownInterval)));
    assert_eq!(unpublished.construction_work(), IntervalWork::default());
    assert_eq!(unpublished.catalogs.values.groups.routing.planes[1][0].intervals(), 0);
    assert!(unpublished.catalogs.values.groups.routing.planes[1][0].pending_work().is_none());
}
