use sha2::{Digest, Sha256};
use crate::{ArchiveError, Checkpoint, Hash, Interval, integer, range_cover};
use crate::protocol::{checkpoint_for_cover, checkpoint_from_fold, empty_fold, fold_peak};

/// Immutable public delay profile, bound into all scheduled node/checkpoint
/// hashes. A scheduled proof must be checked with its original count/profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledContext { log_context: Hash, base_height: u32 }

impl ScheduledContext {
    pub fn new(log_context: Hash, base_height: u32) -> Result<Self, ArchiveError> {
        if base_height >= usize::BITS { return Err(ArchiveError::InvalidInterval); }
        Ok(Self { log_context, base_height })
    }
    pub fn log_context(self) -> Hash { self.log_context }
    pub fn base_height(self) -> u32 { self.base_height }
    pub fn binding(self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"ats-counter/scheduled-context/v1\0");
        hash.update(self.log_context);
        integer(&mut hash, self.base_height as usize);
        hash.finalize().into()
    }
    pub fn ready_at(self, interval: Interval) -> Option<usize> {
        let end = interval.end()?;
        if interval.height <= self.base_height { Some(end) }
        else { end.checked_add((1usize << interval.height) >> self.base_height) }
    }
    pub fn ready(self, interval: Interval, count: usize) -> bool {
        self.ready_at(interval).is_some_and(|deadline| deadline <= count)
    }
    pub fn range(self, start: usize, end: usize, count: usize) -> Option<Vec<Interval>> {
        if end > count { return None; }
        let mut stack = range_cover(start, end)?;
        stack.reverse();
        let mut result = Vec::new();
        while let Some(interval) = stack.pop() {
            if self.ready(interval, count) { result.push(interval); }
            else {
                let (left, right) = interval.children()?;
                stack.push(right); stack.push(left);
            }
        }
        Some(result)
    }
    pub fn cover(self, count: usize) -> Vec<Interval> { self.range(0, count, count).expect("valid prefix with ready leaves") }

    /// First service tick. Deferred children are ready at the PREVIOUS tick;
    /// small immediate jobs may consume children completed earlier this tick.
    pub fn released(self, count: usize, height: u32) -> Option<Interval> {
        if height == 0 { return None; }
        let size = 1usize.checked_shl(height)?;
        let end = if height <= self.base_height { count }
            else { count.checked_sub((size >> (self.base_height + 1)).checked_add(1)?)? };
        if end < size || end % size != 0 { return None; }
        let interval = Interval { start: end - size, height };
        self.ready_at(interval)?;
        Some(interval)
    }
}

pub fn scheduled_checkpoint(context: ScheduledContext, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
    checkpoint_for_cover(&context.binding(), count, &context.cover(count), roots)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PublicationWork {
    pub updates: usize,
    pub cover_entries: usize,
    pub shared_prefix_entries: usize,
    pub fold_hashes: usize,
    pub wrapper_hashes: usize,
    pub empty_hashes: usize,
    pub context_hashes: usize,
}

impl PublicationWork {
    /// Includes the one-time profile-context binding hash.
    pub fn hashes(self) -> usize { self.fold_hashes + self.wrapper_hashes + self.empty_hashes + self.context_hashes }
}

/// Cache for immutable interval roots. Call once after all completions for an
/// event; root lookup is a separate caller cost. This cache supplies neither a
/// construction scheduler nor semantic certification of the supplied roots.
#[derive(Debug)]
pub struct ReadyCheckpointCache {
    context: ScheduledContext,
    bound: Hash,
    empty: Hash,
    current: Checkpoint,
    peaks: Vec<Interval>,
    folds: Vec<Hash>,
    work: PublicationWork,
    failed: bool,
}

impl ReadyCheckpointCache {
    pub fn new(context: ScheduledContext) -> Self {
        Self::with_binding(context, context.binding(), 1)
    }
    /// Internal reuse of ready-cover geometry with another authenticated format.
    /// The caller must already bind the immutable delay profile in `bound`.
    pub(crate) fn with_binding(context: ScheduledContext, bound: Hash, context_hashes: usize) -> Self {
        let empty = empty_fold(&bound);
        Self { context, bound, empty, current: checkpoint_from_fold(&bound, 0, empty), peaks: Vec::new(), folds: Vec::new(),
            work: PublicationWork { wrapper_hashes: 1, empty_hashes: 1, context_hashes, ..Default::default() }, failed: false }
    }
    pub fn bound_context(&self) -> Hash { self.bound }
    pub(crate) fn empty(&self) -> Hash { self.empty }
    pub fn checkpoint(&self) -> Result<Checkpoint, ArchiveError> {
        if self.failed { Err(ArchiveError::Failed) } else { Ok(self.current) }
    }
    pub fn work(&self) -> PublicationWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        self.peaks.capacity() * std::mem::size_of::<Interval>() + self.folds.capacity() * std::mem::size_of::<Hash>()
    }
    pub fn advance(&mut self, count: usize, mut root: impl FnMut(Interval) -> Result<Hash, ArchiveError>) -> Result<Checkpoint, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        self.failed = true;
        if self.current.count.checked_add(1) != Some(count) { return Err(ArchiveError::OutsideHistory); }
        let peaks = self.context.cover(count);
        let shared = self.peaks.iter().zip(&peaks).take_while(|(a, b)| a == b).count();
        let mut folded = if shared == 0 { self.empty } else { self.folds[shared - 1] };
        self.folds.truncate(shared);
        for &interval in &peaks[shared..] {
            folded = fold_peak(&self.bound, interval, folded, root(interval)?);
            self.folds.push(folded);
            self.work.fold_hashes += 1;
        }
        self.work.cover_entries += peaks.len();
        self.work.shared_prefix_entries += shared;
        self.work.updates += 1;
        self.peaks = peaks;
        self.current = checkpoint_from_fold(&self.bound, count, folded);
        self.work.wrapper_hashes += 1;
        self.failed = false;
        Ok(self.current)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use super::*;

    fn root(interval: Interval) -> Hash {
        let mut hash = [13; 32];
        hash[..8].copy_from_slice(&(interval.start as u64).to_le_bytes());
        hash[8..12].copy_from_slice(&interval.height.to_le_bytes());
        hash
    }

    // Independent leaf-by-leaf reduction, with deadlines calculated in u128.
    fn oracle(start: usize, end: usize, count: usize, base: u32) -> Vec<Interval> {
        let mut stack = Vec::<Interval>::new();
        for position in start..end {
            stack.push(Interval { start: position, height: 0 });
            while stack.len() >= 2 {
                let len = stack.len();
                let a = stack[len - 2]; let b = stack[len - 1];
                if a.height != b.height { break; }
                let height = a.height + 1;
                let size = 1u128 << height;
                if a.start as u128 % size != 0 { break; }
                let finish = a.start as u128 + size + if height <= base { 0 } else { size >> base };
                if finish > count as u128 { break; }
                stack.truncate(len - 2);
                stack.push(Interval { start: a.start, height });
            }
        }
        stack
    }

    #[test]
    fn ready_geometry_matches_independent_reduction_and_bounds_each_height() {
        for base in 0..=5 {
            let context = ScheduledContext::new([29; 32], base).unwrap();
            for count in 0..=513 {
                let actual = context.cover(count);
                assert_eq!(actual, oracle(0, count, count, base));
                let mut levels = [0usize; usize::BITS as usize];
                for interval in actual { levels[interval.height as usize] += 1; }
                assert!(levels.iter().all(|&n| n <= 3));
                for height in 1..usize::BITS {
                    if let Some(interval) = context.released(count, height) {
                        let deadline = context.ready_at(interval).unwrap();
                        let (a, b) = interval.children().unwrap();
                        let available = if height <= base { count } else { count - 1 };
                        assert!(context.ready(a, available) && context.ready(b, available));
                        assert_eq!(deadline - count + 1, if height <= base { 1 } else { (1usize << height) >> (base + 1) });
                    }
                }
            }
            for count in 0..=24 {
                for end in 0..=count {
                    for start in 0..=end { assert_eq!(context.range(start, end, count), Some(oracle(start, end, count, base))); }
                }
            }
            for count in [usize::MAX / 2, 1usize << (usize::BITS - 1), usize::MAX - 1, usize::MAX] {
                let intervals = context.cover(count);
                let mut position = 0;
                let mut levels = [0usize; usize::BITS as usize];
                for interval in intervals {
                    assert_eq!(interval.start, position);
                    assert!(context.ready(interval, count));
                    position = interval.end().unwrap();
                    levels[interval.height as usize] += 1;
                }
                assert_eq!(position, count);
                assert!(levels.iter().all(|&n| n <= 3));
            }
            assert!(context.range(2, 1, 2).is_none());
            assert!(context.range(0, 3, 2).is_none());
        }
        assert_eq!(ScheduledContext::new([0; 32], usize::BITS), Err(ArchiveError::InvalidInterval));
    }

    #[test]
    fn scheduled_fold_cache_matches_all_prefix_roots_and_linear_publication_charges() {
        for base in 0..=5 {
            let context = ScheduledContext::new([37; 32], base).unwrap();
            let mut cache = ReadyCheckpointCache::new(context);
            let mut charged = HashSet::new();
            let mut saved = vec![cache.checkpoint().unwrap()];
            assert_eq!(cache.work().hashes(), 3);
            for count in 1..=4097 {
                let peaks = context.cover(count);
                let shared = cache.peaks.iter().zip(&peaks).take_while(|(a, b)| a == b).count();
                let first = peaks[shared];
                let changed = peaks.len() - shared;
                assert!(charged.insert((first.start, first.height)));
                assert_eq!(context.ready_at(first), Some(count));
                assert!(count - first.start <= 2 * (1usize << first.height));
                assert!(changed <= 3 * (first.height as usize + 1));
                let mut lookups = 0;
                let before = cache.work();
                let cp = cache.advance(count, |interval| { lookups += 1; Ok(root(interval)) }).unwrap();
                assert_eq!(lookups, changed);
                assert_eq!(cache.work().hashes() - before.hashes(), changed + 1);
                let roots: Vec<_> = peaks.iter().copied().map(root).collect();
                assert_eq!(Some(cp), scheduled_checkpoint(context, count, &roots));
                assert!(cache.work().fold_hashes <= 12 * count);
                assert!(cache.work().hashes() <= 13 * count + 3);
                saved.push(cp);
            }
            for cp in saved {
                let roots: Vec<_> = context.cover(cp.count).into_iter().map(root).collect();
                assert_eq!(Some(cp), scheduled_checkpoint(context, cp.count, &roots));
            }
            assert!(cache.heap_bytes() <= 1024 * usize::BITS as usize);
            assert_ne!(context.binding(), ScheduledContext::new([37; 32], base + 1).unwrap().binding());
            assert_ne!(context.binding(), ScheduledContext::new([38; 32], base).unwrap().binding());
        }
        let context = ScheduledContext::new([0; 32], 0).unwrap();
        let mut interrupted = ReadyCheckpointCache::new(context);
        assert_eq!(interrupted.advance(1, |_| Err(ArchiveError::Invariant)), Err(ArchiveError::Invariant));
        assert_eq!(interrupted.checkpoint(), Err(ArchiveError::Failed));
        assert_eq!(interrupted.advance(1, |i| Ok(root(i))), Err(ArchiveError::Failed));
        let mut wrong_count = ReadyCheckpointCache::new(context);
        assert_eq!(wrong_count.advance(2, |i| Ok(root(i))), Err(ArchiveError::OutsideHistory));
        assert_eq!(wrong_count.checkpoint(), Err(ArchiveError::Failed));
    }
}
