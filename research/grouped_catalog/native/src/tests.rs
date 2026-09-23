use crate::bits::{BitBuffer, mask};
use crate::{BuildError, RankKind, RankLayout, RankPlane, RoutingArchive,
            SelectError, SelectIndex, SelectKind, GroupRef, GroupedRoutingArchive};
use crate::{HashedGroupArchive, SourceRecord, record_digest};
use sha2::{Digest, Sha256};

fn shuffled(values: &mut [u64], state: &mut u64) {
    for i in (1..values.len()).rev() {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        values.swap(i, *state as usize % (i + 1));
    }
}

fn assert_sequence(plane: &RankPlane, interval: usize, input: &[u64]) {
    let mut seen = vec![0; 1usize << plane.layout().alphabet_bits()];
    for (position, &symbol) in input.iter().enumerate() {
        assert_eq!(plane.query(interval, position), Some((symbol, seen[symbol as usize])));
        seen[symbol as usize] += 1;
    }
    assert_eq!(plane.query(interval, input.len()), None);
}

#[test]
fn packed_fields_round_trip_overwrite_and_cross_word_boundaries() {
    let mut state = 91746u64;
    for width in 0..=64 {
        for offset in 0..64 {
            let mut buffer: BitBuffer = BitBuffer::default();
            buffer.extend_zeroed(offset + 79 * width as usize + 64).unwrap();
            let mut values = Vec::new();
            for i in 0..79 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let value = state & mask(width);
                buffer.write(offset + i * width as usize, width, value);
                values.push(value);
            }
            for (i, &value) in values.iter().enumerate() {
                assert_eq!(buffer.read(offset + i * width as usize, width), value);
            }
            for i in (0..79).step_by(2) {
                values[i] ^= mask(width);
                buffer.write(offset + i * width as usize, width, values[i]);
            }
            for (i, &value) in values.iter().enumerate() {
                assert_eq!(buffer.read(offset + i * width as usize, width), value);
            }
            assert_eq!(buffer.read(0, offset as u32), 0);
            assert_eq!(buffer.read(offset + 79 * width as usize, 64), 0);
        }
    }
}

#[test]
fn packed_windows_match_independent_bit_oracle() {
    let mut buffer: BitBuffer = BitBuffer::default();
    buffer.extend_zeroed(333).unwrap();
    let mut bits = vec![false; 333];
    for (i, bit) in bits.iter_mut().enumerate() {
        *bit = (i * i + i / 7) % 11 < 5;
        buffer.write(i, 1, u64::from(*bit));
    }
    for start in 0..=333 {
        for width in 0..=64.min(333 - start) {
            let expected = (0..width).fold(0, |word, bit| word | (u64::from(bits[start + bit]) << bit));
            assert_eq!(buffer.read(start, width as u32), expected);
        }
    }
}

#[test]
fn invalid_inputs_leave_published_intervals_unchanged() {
    assert!(matches!(RankLayout::new(0, 0), Err(BuildError::InvalidLength)));
    assert!(matches!(RankLayout::new(3, 1), Err(BuildError::InvalidLength)));
    assert!(matches!(RankLayout::new(8, 4), Err(BuildError::InvalidAlphabet)));
    assert!(matches!(RankLayout::with_kind(8, 1, RankKind::TwoLevel, Some(0)),
                     Err(BuildError::InvalidAlphabet)));
    let good = [0, 1, 2, 3, 0, 1, 2, 3];
    let mut plane = RankPlane::new(RankLayout::new(8, 2).unwrap());
    plane.push(&good).unwrap();
    let bits = plane.payload_bits();
    let heap = plane.allocated_heap_bytes();
    assert_eq!(plane.push(&[0; 8]), Err(BuildError::UnbalancedFrequency));
    assert_eq!(plane.push(&[4; 8]), Err(BuildError::SymbolOutOfRange));
    assert_eq!(plane.push(&[0; 4]), Err(BuildError::InvalidLength));
    assert_eq!(plane.intervals(), 1);
    assert_eq!(plane.payload_bits(), bits);
    assert_eq!(plane.allocated_heap_bytes(), heap);
    assert_sequence(&plane, 0, &good);
    assert_eq!(plane.query(1, 0), None);
}

fn enumerate_balanced(
    prefix: &mut Vec<u64>, counts: &mut [usize], remaining: usize,
    planes: &mut [RankPlane], total: &mut usize,
) {
    if remaining == 0 {
        for plane in planes {
            let interval = plane.intervals();
            plane.push(prefix).unwrap();
            assert_sequence(plane, interval, prefix);
        }
        *total += 1;
        return;
    }
    for symbol in 0..counts.len() {
        if counts[symbol] == 0 { continue; }
        counts[symbol] -= 1;
        prefix.push(symbol as u64);
        enumerate_balanced(prefix, counts, remaining - 1, planes, total);
        prefix.pop();
        counts[symbol] += 1;
    }
}

#[test]
fn exhaustive_small_balanced_sequences_all_three_layouts() {
    for (len, bits, expected) in [(2, 1, 2), (4, 1, 6), (4, 2, 24), (8, 1, 70), (8, 2, 2520)] {
        let mut planes: Vec<_> = [RankKind::WordHistograms, RankKind::LocalRanks, RankKind::TwoLevel]
            .into_iter().map(|kind| RankPlane::new(RankLayout::with_kind(len, bits, kind, None).unwrap())).collect();
        let mut total = 0;
        enumerate_balanced(&mut Vec::new(), &mut vec![len >> bits; 1 << bits], len, &mut planes, &mut total);
        assert_eq!(total, expected);
        for plane in &planes {
            assert_eq!(plane.payload_bits(), total * plane.layout().slot_bits());
        }
    }
}

#[test]
fn stable_old_slots_survive_unaligned_plane_growth() {
    let mut seed = 0x735ab291u64;
    for height in 1..=10 {
        for bits in 1..=height {
            let len = 1usize << height;
            let layout = RankLayout::new(len, bits).unwrap();
            let mut plane = RankPlane::new(layout);
            let mut old = Vec::new();
            for _ in 0..19 {
                let mut input: Vec<_> = (0..len).map(|i| (i % (1 << bits)) as u64).collect();
                shuffled(&mut input, &mut seed);
                plane.push(&input).unwrap();
                old.push(input);
            }
            for (interval, input) in old.iter().enumerate() {
                assert_sequence(&plane, interval, input);
            }
            assert_eq!(plane.payload_bits(), 19 * plane.layout().slot_bits());
        }
    }
}

#[test]
fn general_two_level_minor_rows_and_last_partial_chunks() {
    let mut seed = 37488u64;
    for height in 3..=12 {
        for bits in 1..=3.min(height) {
            let len = 1usize << height;
            for chunk in [1, 2, 3, 5, 7] {
                let layout = RankLayout::with_kind(len, bits, RankKind::TwoLevel, Some(chunk)).unwrap();
                let mut plane = RankPlane::new(layout);
                let mut input: Vec<_> = (0..len).map(|i| (i >> (height - bits)) as u64).collect();
                for _ in 0..3 {
                    let interval = plane.intervals();
                    plane.push(&input).unwrap();
                    assert_sequence(&plane, interval, &input);
                    shuffled(&mut input, &mut seed);
                }
            }
        }
    }
}

#[test]
fn rank_results_and_logical_budgets_at_larger_sizes() {
    let mut seed = 0x2390620u64;
    for height in 1..=16 {
        let len = 1usize << height;
        for bits in 1..=height {
            let layout = RankLayout::new(len, bits).unwrap();
            assert!(layout.slot_bits() <= 16 * len * bits as usize);
            let mut plane = RankPlane::new(layout);
            let mut input: Vec<_> = (0..len).map(|i| (i % (1 << bits)) as u64).collect();
            for profile in 0..3 {
                if profile == 1 { input.sort_unstable(); }
                if profile == 2 { shuffled(&mut input, &mut seed); }
                let resumed = plane.push_owned(input.clone()).unwrap();
                assert!(resumed.steps <= 7 * len);
                let stats = resumed.stats;
                assert_sequence(&plane, profile, &input);
                assert_eq!(stats.symbol_visits, 2 * len);
                assert!(stats.scratch_words <= 2 * len);
                assert!(stats.histogram_cells_written <= 4 * len);
                assert!(stats.counter_reset_cells <= 4 * len);
            }
        }
    }
}

#[test]
fn constant_and_one_occurrence_alphabets_have_no_rank_payload() {
    let mut constant = RankPlane::new(RankLayout::new(32, 0).unwrap());
    for interval in 0..9 {
        constant.push(&[0; 32]).unwrap();
        assert_sequence(&constant, interval, &[0; 32]);
    }
    assert_eq!(constant.payload_bits(), 0);
    assert_eq!(constant.allocated_heap_bytes(), 0);
    assert_eq!(constant.push(&[1; 32]), Err(BuildError::SymbolOutOfRange));
    for height in 1..=16 {
        let len = 1usize << height;
        let layout = RankLayout::new(len, height).unwrap();
        assert_eq!(layout.slot_bits(), len * height as usize);
        let mut plane = RankPlane::new(layout);
        let input: Vec<_> = (0..len as u64).rev().collect();
        plane.push(&input).unwrap();
        assert_sequence(&plane, 0, &input);
    }
}

fn assert_all_routes<K: Ord>(archive: &RoutingArchive<K>, keys: &[K]) {
    assert_eq!(archive.len(), keys.len());
    assert_eq!(archive.cover_records(), keys.len());
    assert!(archive.cover_capacity_words() <= 2 * keys.len());
    let mut total_merged = 0;
    let mut total_projected = 0;
    let mut total_group_comparisons = 0;
    let mut total_group_boundaries = 0;
    let mut total_intervals = 0;
    let mut total_slots = 0;
    for height in 0..(usize::BITS - keys.len().leading_zeros()) {
        let size = 1usize << height;
        if height != 0 { total_merged += keys.len() / size * size; }
        if height != 0 { total_projected += keys.len() / size * size * (1 + height.trailing_zeros() as usize); }
        if height != 0 { total_group_comparisons += keys.len() / size * (size - 1); }
        if height != 0 {
            total_intervals += keys.len() / size;
            total_slots += keys.len() / size * (1 + height.trailing_zeros() as usize);
        }
        for interval in 0..keys.len() / size {
            let mut expected: Vec<_> = (interval * size..(interval + 1) * size).collect();
            expected.sort_by(|a, b| keys[*a].cmp(&keys[*b]).then(a.cmp(b)));
            for (rank, position) in expected.iter().copied().enumerate() {
                let decoded = archive.decode(height, interval, rank).unwrap();
                assert_eq!(decoded.position, position);
                assert_eq!(decoded.jumps, height.count_ones());
            }
            let starts: Vec<_> = expected.iter().copied().enumerate()
                .filter(|(rank, position)| *rank == 0 || keys[expected[rank - 1]] != keys[*position])
                .map(|(_, position)| position).collect();
            if height != 0 { total_group_boundaries += starts.len(); }
            assert_eq!(archive.group_count(height, interval), Some(starts.len()));
            for (group_rank, &position) in starts.iter().enumerate() {
                let decoded = archive.decode_group(height, interval, group_rank).unwrap();
                assert_eq!(decoded.position, position);
                assert_eq!(decoded.jumps, height.count_ones());
            }
            assert_eq!(archive.decode_group(height, interval, starts.len()), None);
            assert_eq!(archive.decode(height, interval, size), None);
        }
        assert_eq!(archive.decode(height, keys.len() / size, 0), None);
        assert_eq!(archive.group_count(height, keys.len() / size), None);
        assert_eq!(archive.decode_group(height, keys.len() / size, 0), None);
    }
    let work = archive.work();
    assert_eq!(work.merged_records, total_merged);
    assert_eq!(work.projected_labels, total_projected);
    assert_eq!(work.group_key_comparisons, total_group_comparisons);
    assert_eq!(work.group_boundaries, total_group_boundaries);
    assert_eq!(work.run_allocations, 2 * total_intervals);
    assert_eq!(work.label_allocations, total_slots);
    assert_eq!(work.interval_body_steps, total_merged + total_projected
        + work.rank_body_steps + work.select_body_steps + 3 * total_slots + 4 * total_intervals);
    assert_eq!(work.rank.symbol_visits, 2 * total_projected);
    assert!(work.rank_body_steps <= 7 * total_projected);
    assert!(work.key_comparisons <= total_merged);
    let top = keys.len().checked_ilog2().unwrap_or(0);
    assert_eq!(archive.routing_sequences(), (2 * top - top.count_ones()) as usize);
}

#[test]
fn historical_routing_exhaustive_repeated_keys() {
    let mut streams = 0;
    for len in 0..=8 {
        for mut code in 0..3usize.pow(len) {
            let mut archive = RoutingArchive::new();
            let mut keys = Vec::new();
            for _ in 0..len {
                let key = code % 3;
                code /= 3;
                keys.push(key);
                archive.append(key).unwrap();
            }
            assert_all_routes(&archive, &keys);
            assert_eq!(archive.decode(63, usize::MAX, 0), None);
            assert_eq!(archive.decode_group(63, usize::MAX, 0), None);
            streams += 1;
        }
    }
    assert_eq!(streams, 9841);
}

#[test]
fn historical_routes_survive_future_appends_and_stopped_streams() {
    let mut seed = 893451u64;
    let len = 4093;
    let mut random: Vec<_> = (0..len).map(|i| i as u64 % 31).collect();
    shuffled(&mut random, &mut seed);
    let profiles = [vec![0u64; len], (0..len as u64).collect(),
                    (0..len).map(|i| (i as u64).reverse_bits()).collect(), random];
    for keys in profiles {
        let mut archive = RoutingArchive::new();
        let mut frozen = Vec::new();
        for (position, &key) in keys.iter().enumerate() {
            archive.append(key).unwrap();
            let count = position + 1;
            if count == 1 || count.is_power_of_two() || (count - 1).is_power_of_two() {
                assert_all_routes(&archive, &keys[..count]);
                for height in 0..(usize::BITS - count.leading_zeros()) {
                    let size = 1usize << height;
                    if size > count { break; }
                    for rank in [0, size / 2, size - 1] {
                        frozen.push((height, 0, rank, archive.decode(height, 0, rank)));
                    }
                }
            }
        }
        let before = (archive.work(), archive.routing_payload_bits(), archive.routing_heap_bytes());
        assert_all_routes(&archive, &keys);
        for (height, interval, rank, expected) in frozen {
            assert_eq!(archive.decode(height, interval, rank), expected);
        }
        assert_eq!((archive.work(), archive.routing_payload_bits(), archive.routing_heap_bytes()), before);
    }
}

#[test]
fn routing_uses_total_key_order_with_chronological_ties() {
    let keys = [b"".to_vec(), b"z".to_vec(), b"a".to_vec(), b"a\0".to_vec(),
                b"a".to_vec(), vec![255], b"".to_vec(), b"aa".to_vec(),
                b"a\0\0".to_vec(), b"a".to_vec(), b"".to_vec()];
    let mut archive = RoutingArchive::new();
    for key in &keys { archive.append(key.clone()).unwrap(); }
    assert_all_routes(&archive, &keys);
}

fn assert_select(length: usize, positions: &[usize]) -> SelectIndex {
    let index = SelectIndex::new(length, positions).unwrap();
    assert_eq!(index.len(), length);
    assert_eq!(index.ones(), positions.len());
    for (rank, &expected) in positions.iter().enumerate() {
        assert_eq!(index.select(rank), Some(expected));
        assert_eq!(index.rank_before(expected), Some(rank));
        assert_eq!(index.rank_before(expected + 1), Some(rank + 1));
        assert_eq!(index.bit(expected), Some(true));
    }
    for end in (0..=length).step_by(if length <= 64 { 1 } else { 64 }) {
        assert_eq!(index.rank_before(end), Some(positions.partition_point(|&p| p < end)));
        if end < length { assert_eq!(index.bit(end), Some(positions.binary_search(&end).is_ok())); }
    }
    assert_eq!(index.rank_before(length), Some(positions.len()));
    assert_eq!(index.rank_before(length + 1), None);
    assert_eq!(index.bit(length), None);
    assert_eq!(index.select(positions.len()), None);
    assert_eq!(index.select(usize::MAX), None);
    assert!(index.payload_bits() <= length * 64 + 4096);
    index
}

#[test]
fn select_exhaustive_word_patterns_and_full_width() {
    for length in 0..=14 {
        for bits in 0..(1u64 << length) {
            let positions: Vec<_> = (0..length).filter(|&i| (bits >> i) & 1 == 1).collect();
            assert_select(length, &positions);
        }
    }
    for length in [15, 16, 31, 32, 63, 64] {
        for bits in [u64::MAX, 1 << 63, 0xaaaaaaaaaaaaaaaa, 0x8000000100000001] {
            let positions: Vec<_> = (0..length).filter(|&i| (bits >> i) & 1 == 1).collect();
            assert_select(length, &positions);
        }
    }
}

#[test]
fn select_directories_sparse_dense_and_clipped_last_windows() {
    for height in 7..=18 {
        for length in [(1usize << height) - 1, 1 << height, (1 << height) + 13] {
            for modulus in [2, 3, 7, 53, 257] {
                for residue in [0, modulus - 1] {
                    let positions: Vec<_> = (0..length).filter(|i| i % modulus == residue).collect();
                    assert_select(length, &positions);
                }
            }
            assert_select(length, &[0, length - 1]);
            assert_select(length, &[length - 1]);
            assert_select(length, &[]);
            let dense: Vec<_> = (0..length).collect();
            let identity = assert_select(length, &dense);
            assert_eq!(identity.kind(), SelectKind::Identity);
            assert_eq!(identity.allocated_heap_bytes(), 0);
        }
    }
}

#[test]
fn select_long_rows_and_flag_ranks_across_multiple_words() {
    let length = 1 << 21;
    let mut positions = Vec::new();
    for start in [0, 500000, 1100000, 1700000] {
        positions.extend(start..start + 30000);
    }
    let index = assert_select(length, &positions);
    assert!(index.layout().superblocks > 128);
    assert_eq!(index.layout().long_superblocks, 3);
    let spread: Vec<_> = (0..20000).map(|i| i * 53).collect();
    let spread_index = assert_select(length, &spread);
    assert_eq!(spread_index.layout().long_superblocks, 0);
    assert!(spread_index.layout().long_subblocks > 128);
    let partial_long = assert_select(length, &[0, length - 1]);
    assert_eq!(partial_long.layout().long_superblocks, 1);
}

#[test]
fn select_rejects_duplicate_unsorted_and_outside_positions() {
    for (length, positions) in [(0, vec![0]), (64, vec![64]), (65, vec![65]),
                                (65, vec![1, 1]), (65, vec![3, 2]), (65, vec![65, 2])] {
        assert!(matches!(SelectIndex::new(length, &positions), Err(SelectError::InvalidPositions)));
    }
}

#[test]
fn select_dense_prefixes_and_single_group_are_implicit() {
    for length in [1, 65, 1024, 100003] {
        for count in [1, length / 2, length] {
            if count == 0 { continue; }
            let positions: Vec<_> = (0..count).collect();
            let index = assert_select(length, &positions);
            assert_eq!(index.kind(), SelectKind::Identity);
            assert_eq!(index.payload_bits(), 0);
            assert_eq!(index.allocated_heap_bytes(), 0);
        }
    }
}

#[test]
fn clipped_routes_match_independently_sorted_descendants() {
    let len = 1027usize;
    let mut seed = 93208921;
    let mut mixed: Vec<_> = (0..len).map(|i| i as u64 % 23).collect();
    shuffled(&mut mixed, &mut seed);
    for keys in [vec![0u64; len], (0..len).map(|i| (i as u64).reverse_bits()).collect(), mixed] {
        let mut archive = RoutingArchive::new();
        for &key in &keys { archive.append(key).unwrap(); }
        for height in 0..=len.ilog2() {
            let size = 1usize << height;
            for interval in 0..len / size {
                let start = interval * size;
                let mut parent: Vec<_> = (start..start + size).collect();
                parent.sort_by_key(|&i| (keys[i], i));
                let mut parent_rank = vec![0; size];
                for (rank, &position) in parent.iter().enumerate() { parent_rank[position - start] = rank; }
                for target in 0..=height {
                    let child_size = 1usize << target;
                    for child_start in (start..start + size).step_by(child_size) {
                        let mut child: Vec<_> = (child_start..child_start + child_size).collect();
                        child.sort_by_key(|&i| (keys[i], i));
                        for (rank, position) in child.into_iter().enumerate() {
                            let got = archive.route_to_height(height, interval, parent_rank[position - start], target).unwrap();
                            assert_eq!((got.interval, got.rank), (child_start / child_size, rank));
                            assert!(got.jumps <= 2 * (height.max(1).ilog2() + 1));
                            if target == 0 { assert_eq!(got.jumps, height.count_ones()); }
                        }
                    }
                }
                assert_eq!(archive.route_to_height(height, interval, 0, height + 1), None);
                assert_eq!(archive.route_to_height(height, interval, size, height), None);
            }
        }
    }
}

fn assert_occurrence_groups(archive: &GroupedRoutingArchive<u64>, keys: &[u64]) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut identities = BTreeMap::new();
    let (mut scans, mut mask_updates, mut branches) = (0, 0, 0);
    let (mut groups_emitted, mut intervals) = (0, 0);
    let top = keys.len().checked_ilog2().unwrap_or(0);
    for height in 0..=top {
        let size = 1usize << height;
        if height != 0 { scans += keys.len() / size * size; }
        for interval in 0..keys.len() / size {
            let start = interval * size;
            let mut expected: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
            for (position, &key) in keys.iter().enumerate().skip(start).take(size) {
                expected.entry(key).or_default().push(position);
            }
            if height != 0 { groups_emitted += expected.len(); intervals += 1; }
            assert_eq!(archive.routing().group_count(height, interval), Some(expected.len()));
            for (rank, positions) in expected.values().enumerate() {
                let located = archive.locate_group(height, interval, rank).unwrap();
                assert_eq!(located.summary.count, positions.len());
                assert_eq!((located.summary.first, located.summary.last), (positions[0], *positions.last().unwrap()));
                let mut members = archive.members(located.reference).unwrap();
                assert_eq!(members.by_ref().collect::<Vec<_>>(), *positions);
                assert_eq!(members.visits(), 2 * positions.len() - 1);
                let canonical_height = usize::BITS - (positions[0] ^ positions.last().unwrap()).leading_zeros();
                match located.reference {
                    GroupRef::Leaf(position) => { assert_eq!(positions, &[position]); }
                    GroupRef::Branch { height: born, .. } => assert_eq!(born, canonical_height),
                }
                if let Some(previous) = identities.insert(positions.clone(), located.reference) {
                    assert_eq!(previous, located.reference);
                }
                assert!(located.jumps <= 3 * (height.max(1).ilog2() + 1));
                if height != 0 && positions[0] < start + size / 2 && *positions.last().unwrap() >= start + size / 2 {
                    mask_updates += positions.len();
                    branches += 1;
                }
            }
            assert_eq!(archive.locate_group(height, interval, expected.len()), None);
        }
    }
    let mut offset = 0;
    let mut live = 0;
    for height in (0..=top).rev() {
        let size = 1usize << height;
        if keys.len() & size != 0 {
            live += keys[offset..offset + size].iter().collect::<BTreeSet<_>>().len();
            offset += size;
        }
    }
    assert_eq!(archive.cover_groups(), live);
    assert_eq!(archive.retained_groups(), 2 * keys.len() - live);
    assert_eq!(identities.len(), archive.retained_groups());
    assert_eq!(identities.values().collect::<BTreeSet<_>>().len(), archive.retained_groups());
    let work = archive.work();
    assert_eq!(work.record_scans, scans);
    assert_eq!(work.mask_updates, mask_updates);
    assert_eq!(work.branch_nodes, branches);
    assert_eq!(work.groups_emitted, groups_emitted);
    assert_eq!(work.temporary_allocations, 3 * intervals);
    assert_eq!(work.record_key_comparisons, scans - intervals + groups_emitted);
    assert_eq!(work.marker_writes, branches);
    assert_eq!(work.interval_body_steps, scans + groups_emitted + work.marker_body_steps + 5 * intervals);
    assert!(work.key_comparisons <= scans);
    assert!(archive.members(GroupRef::Leaf(keys.len())).is_none());
    assert!(archive.members(GroupRef::Branch { height: 64, index: 0 }).is_none());
    assert_eq!(archive.locate_group(64, 0, 0), None);
}

#[test]
fn direct_group_locations_exhaustive_and_shared_identically() {
    let mut streams = 0;
    for len in 0..=8 {
        for mut code in 0..3usize.pow(len) {
            let mut archive = GroupedRoutingArchive::new();
            let mut keys = Vec::new();
            for _ in 0..len {
                let key = (code % 3) as u64;
                code /= 3;
                keys.push(key);
                archive.append(key).unwrap();
                assert_eq!(archive.retained_groups(), 2 * keys.len() - archive.cover_groups());
            }
            assert_occurrence_groups(&archive, &keys);
            streams += 1;
        }
    }
    assert_eq!(streams, 9841);
}

#[test]
fn direct_group_masks_survive_future_branches_and_stopped_input() {
    for born in 1..=8 {
        let mut keys: Vec<_> = (1000..1256).collect();
        keys[0] = 0;
        keys[1 << (born - 1)] = 0;
        let mut archive = GroupedRoutingArchive::new();
        for &key in &keys { archive.append(key).unwrap(); }
        let old = archive.locate_group(8, 0, 0).unwrap();
        assert!(matches!(old.reference, GroupRef::Branch { height, .. } if height == born));
        for position in 256..512 {
            let key = if position == 256 { 0 } else { 1000 + position as u64 };
            keys.push(key);
            archive.append(key).unwrap();
        }
        assert_eq!(archive.locate_group(8, 0, 0), Some(old));
        let new = archive.locate_group(9, 0, 0).unwrap();
        assert_eq!(new.summary.count, 3);
        assert!(matches!(new.reference, GroupRef::Branch { height: 9, .. }));
        let before = (archive.work(), archive.helper_heap_bytes(), archive.marker_payload_bits(), archive.routing().work());
        assert_occurrence_groups(&archive, &keys);
        assert_eq!(before, (archive.work(), archive.helper_heap_bytes(), archive.marker_payload_bits(), archive.routing().work()));
    }
}

#[test]
fn direct_groups_cover_hot_fresh_and_interleaved_keys() {
    let len = 1027;
    let mut seed = 12083479;
    let mut mixed: Vec<_> = (0..len).map(|i| i as u64 % 23).collect();
    shuffled(&mut mixed, &mut seed);
    for keys in [vec![0u64; len], (0..len).map(|i| (i as u64).reverse_bits()).collect(), mixed] {
        let mut archive = GroupedRoutingArchive::new();
        for &key in &keys { archive.append(key).unwrap(); }
        assert_occurrence_groups(&archive, &keys);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn cached_value_hashes_match_independent_python_fixtures() {
    let records = [
        SourceRecord { key: [0; 32], payload: vec![] },
        SourceRecord { key: [255; 32], payload: (0..80).collect() },
        SourceRecord { key: [0; 32], payload: b"a\0b".to_vec() },
        SourceRecord { key: [1; 32], payload: vec![255] },
        SourceRecord { key: [0; 32], payload: b"a\0b".to_vec() },
    ];
    let expected = [
        "abfb8fa653b9f30c77059915be393b110a640502877359279ed645520604083f",
        "51d142c1202e785d583f9751102662f85218c7a8908c5e59a83154893fe7b80f",
        "5164f6471ecb8af615839922d96663fdf2a5c18c2ece188829b04da82c4b7baf",
        "194ce106290243e6807510c04f79554d59e8d8909ffbffbe45bbafd43f707f8b",
        "a6cc3ac9378b2dc874970b5a4928c9e5f9ea898658c1b00b5f97a1a38f2f02f3",
    ];
    let mut archive = HashedGroupArchive::new();
    for (position, record) in records.iter().enumerate() {
        assert_eq!(hex(&record_digest(position, record)), expected[position]);
        archive.append(record.clone()).unwrap();
    }
    assert_eq!(hex(&archive.value(GroupRef::Leaf(0)).unwrap().digest),
        "363833f30c790f6bbb0ab566ae4a09596d0d8e56ad8344d26697ac630f17f7d3");
    assert_eq!(hex(&archive.value(GroupRef::Leaf(1)).unwrap().digest),
        "d48ede7ddee204494ce0ee8ceefcdb8479c36fb994cc9e2c376818db390793d2");
    let old = archive.historical_value(2, 0, 0).unwrap();
    assert_eq!((old.count, old.first, old.last), (2, 0, 2));
    assert_eq!(hex(&old.digest), "21b79e46d188a29fa3fdfaf7a5e60d67739d410dcf0b63abd734b4f5ef3d0913");
    for key in 3..=5 { archive.append(SourceRecord { key: [key; 32], payload: vec![] }).unwrap(); }
    assert_eq!(archive.historical_value(2, 0, 0), Some(old));
    assert_eq!(hex(&archive.historical_value(3, 0, 0).unwrap().digest),
        "12915bda99c3f912870606bac11c015a834f95f2555d8e1739adaf87cf14ad1c");
    assert_eq!(&old.encode()[0..8], &2u64.to_be_bytes());
    assert_eq!(&old.encode()[40..48], &0u64.to_be_bytes());
    assert_eq!(&old.encode()[80..88], &2u64.to_be_bytes());
    assert_eq!(hex(&Sha256::digest(old.encode())),
        "dc75a5a027458490d9d90fb971b1b51c39bdc090dedc9c96cd566b65b464a7a1");
}

#[test]
fn historical_cached_values_match_raw_source_reconstruction_and_work_counts() {
    use std::collections::BTreeMap;
    let len = 257;
    let mut seed = 780531;
    let mut repeated: Vec<_> = (0..len).map(|i| i as u64 % 19).collect();
    shuffled(&mut repeated, &mut seed);
    for labels in [vec![0u64; len], (0..len as u64).collect(), repeated] {
        let mut archive = HashedGroupArchive::new();
        let mut references = Vec::new();
        for (position, &label) in labels.iter().enumerate() {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&label.to_be_bytes());
            let payload: Vec<_> = (0..position % 129).map(|i| (i ^ position) as u8).collect();
            let mut encoded = b"record\0".to_vec();
            encoded.extend_from_slice(&key);
            encoded.extend_from_slice(&(position as u64).to_be_bytes());
            encoded.extend_from_slice(&(payload.len() as u64).to_be_bytes());
            encoded.extend_from_slice(&payload);
            references.push(Sha256::digest(encoded));
            archive.append(SourceRecord { key, payload }).unwrap();
        }
        let mut born = 0;
        let mut membership = 0;
        let mut groups_visited = 0;
        let mut intervals = 0;
        for height in 0..=len.ilog2() {
            let size = 1usize << height;
            for interval in 0..len / size {
                let start = interval * size;
                let mut grouped = BTreeMap::<u64, Vec<usize>>::new();
                for (position, &key) in labels.iter().enumerate().skip(start).take(size) {
                    grouped.entry(key).or_default().push(position);
                }
                groups_visited += grouped.len();
                intervals += 1;
                for (rank, positions) in grouped.values().enumerate() {
                    let mut bytes = b"values\0".to_vec();
                    bytes.extend_from_slice(&(positions.len() as u64).to_be_bytes());
                    for &position in positions { bytes.extend_from_slice(&references[position]); }
                    let expected: [u8; 32] = Sha256::digest(bytes).into();
                    let value = archive.historical_value(height, interval, rank).unwrap();
                    assert_eq!(value.digest, expected);
                    assert_eq!((value.count, value.first, value.last), (positions.len(), positions[0], *positions.last().unwrap()));
                    assert_eq!(value.first_digest.as_slice(), references[value.first].as_slice());
                    assert_eq!(value.last_digest.as_slice(), references[value.last].as_slice());
                    if height != 0 && positions[0] < start + size / 2 && *positions.last().unwrap() >= start + size / 2 {
                        born += 1;
                        membership += positions.len();
                    }
                }
                assert_eq!(archive.historical_value(height, interval, grouped.len()), None);
            }
        }
        assert_eq!(archive.cached_list_hashes(), len + born);
        assert_eq!(archive.cached_list_hashes(), archive.groups().retained_groups());
        let work = archive.work();
        assert_eq!(work.list_hashes, len + born);
        assert_eq!(work.list_references, len + membership);
        assert_eq!(work.group_node_visits, 0);
        assert_eq!(work.groups_visited, groups_visited);
        assert_eq!(work.joined_groups, born);
        assert_eq!(work.interval_body_steps, intervals + groups_visited + membership + born);
        assert_eq!(work.entry_writes, 0);
        assert_eq!(work.entry_allocations, 0);
        assert_eq!(work.list_bytes, 15 * (len + born) + 32 * (len + membership));
        assert_eq!(work.record_bytes, 55 * len + (0..len).map(|i| i % 129).sum::<usize>());
    }
}
