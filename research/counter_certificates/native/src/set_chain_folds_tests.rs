use super::*;
use crate::set_chain_oracle::hash;

pub(super) fn root(interval: Interval) -> Hash {
    hash(&[b"set-fold-test-node", &(interval.start as u64).to_be_bytes(), &(interval.height as u64).to_be_bytes()])
}
// Independently reduce individual leaves using u128 deadlines, with no
// ready-range, anchor, valuation or publication-cut helper.
pub(super) fn leaf_cover(start: usize, end: usize, count: usize) -> Vec<Interval> {
    let mut stack = Vec::<Interval>::new();
    for position in start..end {
        stack.push(Interval { start: position, height: 0 });
        while stack.len() >= 2 {
            let size = stack.len(); let a = stack[size - 2]; let b = stack[size - 1];
            if a.height != b.height { break; }
            let mass = 1u128 << (a.height + 1);
            if a.start as u128 % mass != 0 || a.start as u128 + 2 * mass > count as u128 { break; }
            stack.truncate(size - 2); stack.push(Interval { start: a.start, height: a.height + 1 });
        }
    }
    stack
}
pub(super) fn literal_empty(binding: Hash) -> Hash { hash(&[b"ats-counter/peak-empty/v1\0", &binding]) }
pub(super) fn literal_fold(binding: Hash, interval: Interval, before: Hash, node_root: Hash) -> Hash {
    hash(&[b"ats-counter/peak-fold/v1\0", &binding, &(interval.start as u64).to_be_bytes(),
        &(interval.height as u64).to_be_bytes(), &before, &node_root])
}
pub(super) fn literal_wrapper(binding: Hash, count: usize, folded: Hash) -> Checkpoint {
    Checkpoint { count, root: hash(&[b"ats-counter/checkpoint/v2\0", &binding, &(count as u64).to_be_bytes(), &folded]) }
}
pub(super) fn literal_checkpoint(binding: Hash, count: usize, intervals: &[Interval]) -> (Checkpoint, Vec<Hash>) {
    let mut folds = vec![literal_empty(binding)];
    for &interval in intervals { folds.push(literal_fold(binding, interval, *folds.last().unwrap(), root(interval))); }
    (literal_wrapper(binding, count, *folds.last().unwrap()), folds)
}

#[test]
fn ready_ranges_and_gap_anchors_match_leaf_reduction_and_native_extremes() {
    let mut ranges = 0; let mut anchors = 0;
    for count in 0..=64 { for end in 0..=count { for start in 0..=end {
        let got: Vec<_> = SetReadyRange::new(start, end, count).unwrap().collect();
        assert_eq!(got, leaf_cover(start, end, count)); ranges += 1;
        for i in got { assert!(set_chain_ready_at(i).unwrap() <= count); }
    } } }
    for count in 0..=513 {
        let cover = leaf_cover(0, count, count); let mut levels = [0; usize::BITS as usize];
        for i in &cover { levels[i.height as usize] += 1; }
        assert!(levels.iter().all(|&n| n <= 3));
        for position in 0..count {
            let expected = cover.iter().find(|i| i.start <= position && i.end().unwrap() > position).copied();
            let got = set_chain_anchor_interval(count, position); assert_eq!(got, expected); anchors += 1;
            let i = got.unwrap(); let gap = count - position - 1;
            assert!(i.height == 0 || 1usize << i.height <= gap);
            let suffix: Vec<_> = SetReadyRange::new(i.start, count, count).unwrap().collect();
            assert_eq!(suffix, cover.iter().copied().filter(|r| r.start >= i.start).collect::<Vec<_>>());
            assert!(suffix.len() <= 3 * (usize::BITS - (gap + 1).leading_zeros()) as usize);
        }
        assert!(set_chain_anchor_interval(count, count).is_none());
    }
    let other = crate::ScheduledContext::new([0; 32], 0).unwrap(); let mut large = 0;
    for count in [1usize << 32, (1usize << 40) + 19, 1usize << 63, usize::MAX - 17, usize::MAX - 1, usize::MAX] {
        let cover = other.cover(count);
        assert_eq!(SetReadyRange::new(0, count, count).unwrap().collect::<Vec<_>>(), cover);
        for &i in &cover { assert!(i.start as u128 + (1u128 << i.height) * if i.height == 0 { 1 } else { 2 } <= count as u128); }
        for gap in [0, 1, 2, 3, 7, 15, 63, 127, 1023, 1usize << 20, 1usize << 31, count / 2, count - 1] {
            let position = count - gap - 1;
            let ancestor = set_chain_anchor_interval(count, position).unwrap();
            assert!(cover.contains(&ancestor));
            assert_eq!(SetReadyRange::new(ancestor.start, count, count).unwrap().collect::<Vec<_>>(),
                cover.iter().copied().filter(|i| i.start >= ancestor.start).collect::<Vec<_>>());
            assert!(ancestor.height == 0 || 1usize << ancestor.height <= gap); large += 1;
        }
        for (a, b) in [(0, count / 3), (count / 7, count - count / 11), (count - 19, count - 3)] {
            assert_eq!(SetReadyRange::new(a, b, count).unwrap().collect::<Vec<_>>(), other.range(a, b, count).unwrap()); large += 1;
        }
    }
    assert!(SetReadyRange::new(2, 1, 3).is_none()); assert!(SetReadyRange::new(0, 4, 3).is_none());
    assert!(set_chain_ready_at(Interval { start: 1, height: 1 }).is_none());
    assert!(set_chain_ready_at(Interval { start: 0, height: usize::BITS }).is_none());
    assert!(set_chain_ready_at(Interval { start: usize::MAX, height: 0 }).is_none());
    assert_eq!(set_chain_ready_at(Interval { start: usize::MAX - 1, height: 0 }), Some(usize::MAX));
    assert_eq!((ranges, anchors, large), (47905, 131841, 96));
}

#[test]
fn literal_original_checkpoint_suffixes_reject_changed_prefix_roots_cuts_and_splices() {
    let context = SetChainContext::new([61; 32]); let mut cases = 0; let mut mutations = 0;
    for count in 0..=257 {
        let intervals = leaf_cover(0, count, count); let roots: Vec<_> = intervals.iter().copied().map(root).collect();
        let (cp, folds) = literal_checkpoint(context.binding(), count, &intervals);
        assert_eq!(set_chain_checkpoint(context, count, &roots), Some(cp));
        let mut extra = roots.clone(); extra.push([0; 32]); assert!(set_chain_checkpoint(context, count, &extra).is_none());
        if !roots.is_empty() { assert!(set_chain_checkpoint(context, count, &roots[1..]).is_none()); }
        for cut in 0..=intervals.len() {
            let start = intervals.get(cut).map_or(count, |i| i.start);
            let proof = SetFoldSuffix { prefix: folds[cut], roots: roots[cut..].to_vec() };
            assert!(verify_set_chain_fold_suffix(context, cp, start, &proof)); cases += 1;
            let mut changed = proof.clone(); changed.prefix[0] ^= 1;
            assert!(!verify_set_chain_fold_suffix(context, cp, start, &changed)); mutations += 1;
            assert!(!verify_set_chain_fold_suffix(SetChainContext::new([62; 32]), cp, start, &proof)); mutations += 1;
            assert!(!verify_set_chain_fold_suffix(context, Checkpoint { count: count + 1, ..cp }, start, &proof)); mutations += 1;
            let mut changed = proof.clone(); changed.roots.push([0; 32]);
            assert!(!verify_set_chain_fold_suffix(context, cp, start, &changed)); mutations += 1;
            if !proof.roots.is_empty() {
                let mut changed = proof.clone(); changed.roots.pop(); assert!(!verify_set_chain_fold_suffix(context, cp, start, &changed));
                let mut changed = proof.clone(); changed.roots[0][0] ^= 1; assert!(!verify_set_chain_fold_suffix(context, cp, start, &changed)); mutations += 2;
            }
            if let Some(i) = intervals.get(cut).filter(|i| i.height > 0) {
                assert!(!verify_set_chain_fold_suffix(context, cp, i.start + 1, &proof)); mutations += 1;
            }
        }
        assert!(!verify_set_chain_fold_suffix(context, cp, count + 1, &SetFoldSuffix { prefix: folds[0], roots: Vec::new() }));
    }
    assert!(cases > 2000 && mutations > 12000);
    eprintln!("set-fold suffix authentication: cases={cases} rejected_mutations={mutations}");
}
