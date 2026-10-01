use super::*;
use crate::RoutingArchive;

fn reference_distances(height: u32, k: u32) -> Vec<u32> {
    if height == 0 { return Vec::new(); }
    let anchor = (1..=height).filter(|x| x.is_power_of_two()).last().unwrap();
    if height == anchor {
        return (0..32).map(|bit| 1u32 << bit).take_while(|&d| d <= (height / 2).max(1)).collect();
    }
    let j = anchor.ilog2();
    let stride = ((j as u64 + k as u64 - 1) / k as u64).max(1) as u32;
    let radix = 1u32 << stride;
    let mut distances = vec![1u32];
    while let Some(next) = distances.last().unwrap().checked_mul(radix) {
        if (height - anchor) % next != 0 { break; }
        distances.push(next);
    }
    distances
}

#[test]
fn banded_height_rules_match_independent_aligned_decompositions_and_linear_sums() {
    assert_eq!(ArchiveLayout::linear(0), None);
    for k in [1, 2, 3, 4, 8, 32, u32::MAX] {
        let layout = ArchiveLayout::linear(k).unwrap();
        let expected: Vec<_> = (0..=512).map(|h| reference_distances(h, k)).collect();
        for height in 0..=512u32 {
            let distances = &expected[height as usize];
            assert_eq!(layout.rows(height) as usize, distances.len());
            for (row, &distance) in distances.iter().enumerate() {
                assert_eq!(layout.jump_bits(height, row as u32), Some(distance));
            }
            assert_eq!(layout.jump_bits(height, distances.len() as u32), None);
            assert_eq!(layout.step(height, height), None);
            assert_eq!(layout.step(height, height + 1), None);
            for target in 0..=height {
                let mut at = height;
                let mut count = 0;
                while at > target {
                    let choices = &expected[at as usize];
                    let (row, &distance) = choices.iter().enumerate().rev()
                        .find(|(_, d)| **d <= at - target).unwrap();
                    assert_eq!(layout.step(at, target), Some((row as u32, distance)));
                    at -= distance;
                    count += 1;
                }
                assert!(count <= layout.route_bound(height));
            }
        }
        let mut rows = 0u64;
        let mut bits = 0u64;
        for height in 1..=65_536u32 {
            rows += layout.rows(height) as u64;
            let local: u64 = (0..layout.rows(height)).map(|r| layout.jump_bits(height, r).unwrap() as u64).sum();
            assert!(local <= height as u64);
            bits += local;
            assert!(rows <= 3 * height as u64);
            assert!(bits <= (k as u64 + 3) * height as u64);
        }
        // Abstract heights exercise arithmetic beyond addressable 2^height trees.
        for height in [u32::MAX, 1 << 31, (1 << 31) - 1, (1 << 31) + 1] {
            for target in [0, 1, height / 2, height - 1] {
                let (row, distance) = layout.step(height, target).unwrap();
                assert!(row < layout.rows(height));
                assert!(distance <= height - target);
                assert_eq!(layout.jump_bits(height, row), Some(distance));
            }
        }
        assert_eq!(layout.cutoff(0), 1);
        for height in 1..=usize::BITS {
            let end = usize::MAX >> (usize::BITS - height);
            assert_eq!(layout.cutoff(end), height as usize);
        }
    }
}

#[test]
fn banded_rank_transport_preserves_all_old_intervals_and_arbitrary_target_heights() {
    let mut checked = 0;
    for k in [1, 2, 4] {
        let layout = ArchiveLayout::linear(k).unwrap();
        for pattern in 0..5 {
            let keys: Vec<usize> = (0..513usize).map(|position| match pattern {
                0 => 7,
                1 => position,
                2 => 513 - position,
                3 => (position * 29 ^ (position / 5)) % 23,
                _ => (position as u16).reverse_bits() as usize,
            }).collect();
            let mut archive = RoutingArchive::with_layout(layout);
            for &key in &keys { archive.append(key).unwrap(); }
            assert_eq!(archive.layout(), layout);
            let top = keys.len().ilog2();
            let mut projected = 0;
            for height in 0..=top {
                let size = 1usize << height;
                projected += keys.len() / size * size * layout.rows(height) as usize;
                for interval in 0..keys.len() / size {
                    let start = interval * size;
                    let mut sorted: Vec<_> = (start..start + size).collect();
                    sorted.sort_by_key(|&p| (keys[p], p));
                    let mut all_targets = Vec::new();
                    for target in 0..=height {
                        let target_size = 1usize << target;
                        let mut ranks = vec![0; size];
                        for child in (start..start + size).step_by(target_size) {
                            let mut child_sorted: Vec<_> = (child..child + target_size).collect();
                            child_sorted.sort_by_key(|&p| (keys[p], p));
                            for (rank, &p) in child_sorted.iter().enumerate() { ranks[p - start] = rank; }
                        }
                        all_targets.push(ranks);
                    }
                    for (rank, &position) in sorted.iter().enumerate() {
                        assert_eq!(archive.decode(height, interval, rank).unwrap().position, position);
                        for target in 0..=height {
                            let routed = archive.route_to_height(height, interval, rank, target).unwrap();
                            assert_eq!(routed.interval, position >> target);
                            assert_eq!(routed.rank, all_targets[target as usize][position - start]);
                            assert!(routed.jumps as u64 <= layout.route_bound(height));
                            checked += 1;
                        }
                    }
                }
            }
            assert_eq!(archive.work().projected_labels, projected);
            assert_eq!(archive.routing_sequences(), (1..=top).map(|h| layout.rows(h) as usize).sum());
            assert!(archive.routing_payload_bits() <= 48 * keys.len() * (k as usize + 3) * top as usize);
        }
    }
    assert_eq!(checked, 422_415);
}
