use super::*;
use std::collections::{BTreeMap, BTreeSet};
use crate::{Hash, ImplicitInverseIndex, PerfectSlotTable};
use sha2::{Digest, Sha256};

fn drive(universe: usize, positions: &[usize], budget: usize, stages: &mut BTreeSet<String>)
    -> (RepresentativeIndex, RepresentativeWork)
{
    let owned = positions.to_vec();
    let input_bytes = owned.capacity() * size_of::<usize>();
    let mut job = RepresentativeBuilder::new(universe, owned).unwrap();
    assert_eq!(job.heap_bytes(), input_bytes);
    assert_eq!(job.work().steps, 0);
    let mut observed_peak = input_bytes;
    while !job.complete() {
        stages.insert(format!("{:?}", job.stage()));
        let before = (job.stage(), job.select_stage(), job.work(), job.heap_bytes());
        assert!(job.index().is_none());
        assert_eq!(job.advance(0), Ok(0));
        assert_eq!((job.stage(), job.select_stage(), job.work(), job.heap_bytes()), before);
        let used = job.advance(budget).unwrap();
        assert!(used > 0 && used <= budget);
        assert_eq!(job.work().steps - before.2.steps, used);
        assert!(job.work().positions - before.2.positions <= used);
        assert!(job.work().select.steps - before.2.select.steps <= used);
        observed_peak = observed_peak.max(job.heap_bytes());
    }
    stages.insert("Complete".into());
    let work = job.work();
    let memory = job.index().unwrap().memory();
    assert_eq!(work.steps, positions.len() + memory.low_bits.div_ceil(64) + work.select.steps + 6);
    assert!(work.steps <= 200 * positions.len());
    assert_eq!(work.positions, positions.len());
    assert_eq!(work.select.positions_checked, positions.len());
    assert_eq!(work.low_words, memory.low_bits.div_ceil(64));
    assert_eq!(work.low_allocations, usize::from(memory.low_bits != 0));
    assert!(memory.high_bits < 3 * positions.len());
    assert!(memory.padded_high_bits < 6 * positions.len());
    assert!(memory.padded_high_bits.is_power_of_two());
    assert!(memory.low_bits <= 63 * positions.len());
    assert!(work.select.steps <= 32 * memory.padded_high_bits);
    if budget == 1 { assert_eq!(work.peak_heap_bytes, observed_peak); }
    assert_eq!(job.heap_bytes(), memory.heap_bytes);
    assert_eq!(job.advance(usize::MAX), Ok(0));
    assert_eq!(job.work(), work);
    let index = job.finish().unwrap();
    assert_eq!(index.len(), positions.len());
    assert!(!index.is_empty());
    assert_eq!(index.universe(), universe);
    assert_eq!(index.memory(), memory);
    assert_eq!(memory.heap_bytes, index.low.capacity() * size_of::<u64>() + index.high.allocated_heap_bytes());
    for (rank, &position) in positions.iter().enumerate() { assert_eq!(index.select(rank), Some(position)); }
    assert_eq!(index.select(positions.len()), None);
    assert_eq!(index.select(usize::MAX), None);
    (index, work)
}

// Independent individual-bit decomposition, including high-vector padding.
fn literal(index: &RepresentativeIndex, positions: &[usize]) {
    let mut width = 0;
    while (index.universe as u128) / positions.len() as u128 >= (1u128 << (width + 1)) { width += 1; }
    assert_eq!(width, index.width);
    let mut expected_low = vec![false; positions.len() * width as usize];
    let mut expected_high = vec![false; index.high.len()];
    for (rank, &position) in positions.iter().enumerate() {
        for b in 0..width as usize { expected_low[rank * width as usize + b] = position & (1usize << b) != 0; }
        expected_high[position / (1usize << width) + rank] = true;
    }
    for (at, expected) in expected_low.into_iter().enumerate() {
        assert_eq!((index.low[at / 64] >> (at % 64)) & 1 != 0, expected);
    }
    for (at, expected) in expected_high.into_iter().enumerate() { assert_eq!(index.high.bit(at), Some(expected)); }
}

#[test]
fn representative_jobs_exhaust_small_subsets_and_all_outer_service_states() {
    let mut stages = BTreeSet::new();
    let (mut subsets, mut jobs, mut selections) = (0, 0, 0);
    for universe in 1usize..=12 {
        for mask in 1usize..1 << universe {
            let positions: Vec<_> = (0..universe).filter(|&i| mask & (1 << i) != 0).collect();
            subsets += 1;
            let mut expected = None;
            for budget in [1, 7, usize::MAX] {
                let (index, work) = drive(universe, &positions, budget, &mut stages);
                literal(&index, &positions);
                if let Some((ref low, memory, old_work)) = expected {
                    assert_eq!(&index.low, low); assert_eq!(index.memory(), memory); assert_eq!(work, old_work);
                } else { expected = Some((index.low.clone(), index.memory(), work)); }
                jobs += 1; selections += positions.len();
            }
        }
    }
    assert_eq!((subsets, jobs, selections), (8178, 24534, 135171));
    let expected: BTreeSet<_> = ["ReserveLow", "ZeroLow", "Encode", "StartSelect", "Select", "Finish", "Complete"]
        .into_iter().map(String::from).collect();
    assert_eq!(stages, expected);
}

#[test]
fn representative_jobs_cross_word_fields_without_scanning_the_source_universe() {
    let mut stages = BTreeSet::new();
    let (mut fixtures, mut selections) = (0, 0);
    for count in [1usize, 2, 3, 31, 32, 33, 63, 64, 65, 127, 129, 1025, 4099, 65539] {
        for universe in [count, count + 1, count * 65 + 3, usize::MAX / 2 + 1, usize::MAX] {
            for pattern in 0..3 {
                let positions: Vec<_> = (0..count).map(|i| match pattern {
                    0 => i,
                    1 => universe - count + i,
                    _ if count == 1 => universe - 1,
                    _ => (i as u128 * (universe - 1) as u128 / (count - 1) as u128) as usize,
                }).collect();
                for budget in [1, 11, usize::MAX] {
                    let (index, _) = drive(universe, &positions, budget, &mut stages);
                    literal(&index, &positions);
                    fixtures += 1; selections += count;
                }
            }
        }
    }
    assert_eq!(fixtures, 630);
    assert_eq!(selections, 3204585);
    // The input's surplus capacity is a real temporary cost, then released.
    let mut input = Vec::with_capacity(4099);
    input.extend([3, usize::MAX / 2, usize::MAX - 1]);
    let input_bytes = input.capacity() * size_of::<usize>();
    let mut builder = RepresentativeBuilder::new(usize::MAX, input).unwrap();
    assert_eq!(builder.heap_bytes(), input_bytes);
    builder.advance(usize::MAX).unwrap();
    assert!(builder.work().peak_heap_bytes >= input_bytes);
    assert!(builder.index().unwrap().memory().heap_bytes < input_bytes);
}

#[test]
fn representative_jobs_reject_bad_order_bounds_and_unfinished_outputs() {
    assert!(matches!(RepresentativeBuilder::new(0, vec![]), Err(RepresentativeError::Empty)));
    assert!(matches!(RepresentativeBuilder::new(10, vec![]), Err(RepresentativeError::Empty)));
    assert!(matches!(RepresentativeBuilder::new(0, vec![0]), Err(RepresentativeError::InvalidPositions)));
    assert!(matches!(RepresentativeBuilder::new(1, vec![0, 1]), Err(RepresentativeError::InvalidPositions)));
    for (universe, positions) in [(10, vec![2, 1]), (10, vec![1, 1]), (10, vec![1, 10]), (usize::MAX, vec![usize::MAX])] {
        for budget in [1, 7, usize::MAX] {
            let mut builder = RepresentativeBuilder::new(universe, positions.clone()).unwrap();
            loop {
                match builder.advance(budget) {
                    Err(RepresentativeError::InvalidPositions) => break,
                    Ok(used) => assert!(used > 0 && !builder.complete()),
                    other => panic!("unexpected invalid-input result: {other:?}"),
                }
            }
            assert_eq!(builder.stage(), RepresentativeStage::Failed);
            assert!(builder.index().is_none());
            assert_eq!(builder.advance(0), Err(RepresentativeError::Failed));
            assert_eq!(builder.advance(usize::MAX), Err(RepresentativeError::Failed));
            assert!(matches!(builder.finish(), Err(RepresentativeError::Failed)));
        }
    }
    let (index, work) = RepresentativeIndex::new(10000, vec![0, 63, 1024, 9999]).unwrap();
    for at in 0..work.steps {
        let mut builder = RepresentativeBuilder::new(10000, vec![0, 63, 1024, 9999]).unwrap();
        builder.advance(at).unwrap();
        assert!(matches!(builder.finish(), Err(RepresentativeError::Incomplete)));
    }
    assert_eq!(index.select(3), Some(9999));
    let mut overflow = RepresentativeBuilder::new(1, vec![0]).unwrap();
    overflow.work.steps = usize::MAX;
    assert_eq!(overflow.advance(1), Err(RepresentativeError::SizeOverflow));
    assert_eq!(overflow.advance(1), Err(RepresentativeError::Failed));
}

fn label(value: usize) -> Hash { Sha256::digest((value as u64).to_be_bytes()).into() }

#[test]
fn representative_select_composes_with_immutable_source_and_slot_inverse() {
    let (mut intervals, mut queries) = (0, 0);
    for pattern in 0..4 {
        let mut source: Vec<_> = (0..513).map(|i| label(match pattern { 0 => i, 1 => 0, 2 => i % 17, _ => i / 23 })).collect();
        for height in 1..=9 {
            let mass = 1usize << height;
            for start in (0..=513 - mass).step_by(mass) {
                let mut first = BTreeMap::new();
                let mut counts = BTreeMap::new();
                for offset in 0..mass {
                    first.entry(source[start + offset]).or_insert(offset);
                    *counts.entry(source[start + offset]).or_insert(0) += 1;
                }
                let entries: Vec<_> = counts.into_iter().collect();
                let table = (0..4096).find_map(|nonce| PerfectSlotTable::attempt(&entries, label(nonce)).unwrap().0)
                    .expect("successful deterministic diagnostic seed");
                let mut positions: Vec<_> = first.values().copied().collect();
                positions.sort_unstable(); // Test fixture only; live merge supplies order in the proposed archive.
                let (representatives, _) = RepresentativeIndex::new(mass, positions).unwrap();
                let forward = |i| table.ordinal(&source[start + representatives.select(i)?]);
                let (inverse, build) = ImplicitInverseIndex::new(first.len(), height, forward).unwrap();
                assert_eq!(build.forward_evaluations, first.len());
                for round in 0..2 {
                    for query in entries.iter().map(|(k, _)| *k).chain((514..530).map(label)) {
                        if let Some(ordinal) = table.ordinal(&query) {
                            let (rank, work) = inverse.invert(ordinal,
                                |i| table.ordinal(&source[start + representatives.select(i)?])).unwrap();
                            let offset = representatives.select(rank).unwrap();
                            let owner = source[start + offset];
                            assert_eq!(first.get(&owner), Some(&offset));
                            assert_eq!(table.vertex(&owner), table.vertex(&query));
                            assert!(work.forward_evaluations <= height.min(first.len()));
                            if first.contains_key(&query) { assert_eq!(owner, query); }
                            queries += 1;
                        }
                    }
                    if round == 0 { source.extend((0..17).map(|i| label(10000 + i))); }
                }
                source.truncate(513);
                intervals += 1;
            }
        }
    }
    assert_eq!(intervals, 2044);
    assert!(queries > 18000);
}
