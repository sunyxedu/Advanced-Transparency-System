//! Fixed disclosure and readiness geometry for the scheduled Perfect profile.
use sha2::{Digest, Sha256};
use crate::{ArchiveError, Checkpoint, Hash, Interval, PerfectContext, ScheduledAppendWork, ScheduledContext};

pub(crate) const PRODUCER_FINALIZE_FACTOR: usize = 256;
pub(crate) const AUDIT_INTERVAL_FACTOR: usize = 80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectSeedRelease { pub interval: Interval, pub seed: Option<Hash> }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectServiceWindow {
    pub producer_start: usize, pub disclosure: Option<usize>, pub finalize_start: usize, pub deadline: usize,
    pub trial_limit: usize,
    /// Sufficient per-tick allowance if this interval alone were assigned its
    /// full capped preparation bound. The controller shares a global pool.
    pub solo_prepare_quota: usize,
    pub finalize_quota: usize, pub audit_quota: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledPerfectContext { perfect: PerfectContext, timing: ScheduledContext, failure_bits: u16 }
impl ScheduledPerfectContext {
    /// failure_bits controls search-cap and shared-demand tails in the fresh
    /// independent random-function model. It is not a concrete security claim
    /// for the supplied SHA seeds or a guarantee against hostile samplers.
    pub fn new(log_context: Hash, max_keys: u8, failure_bits: u16) -> Option<Self> {
        if failure_bits == 0 { return None; }
        let mut hash = Sha256::new(); hash.update(b"ats-perfect/scheduled-profile/v1\0");
        hash.update(log_context); hash.update(failure_bits.to_be_bytes());
        Some(Self { perfect: PerfectContext::new(hash.finalize().into(), max_keys)?,
            timing: ScheduledContext::new(log_context, 0).ok()?, failure_bits })
    }
    pub fn perfect(self) -> PerfectContext { self.perfect }
    pub fn timing(self) -> ScheduledContext { self.timing }
    pub fn failure_bits(self) -> u16 { self.failure_bits }
    fn cap(self, end: usize) -> usize { usize::from(self.failure_bits) + 2 * (usize::BITS - end.leading_zeros()) as usize + 2 }
    pub fn window(self, interval: Interval) -> Option<PerfectServiceWindow> {
        if interval.height == 0 { return None; }
        let end = interval.end()?; let size = 1usize.checked_shl(interval.height)?;
        let deadline = end.checked_add(size)?; let trial_limit = self.cap(end);
        if size == 2 {
            Some(PerfectServiceWindow { producer_start: deadline, disclosure: None, finalize_start: deadline,
                deadline, trial_limit, solo_prepare_quota: 4, finalize_quota: 2, audit_quota: 6 })
        } else {
            let disclosure = end.checked_add(size / 2)?.checked_add(size / 4)?;
            Some(PerfectServiceWindow { producer_start: end.checked_add(size / 2)?.checked_add(1)?,
                disclosure: Some(disclosure), finalize_start: disclosure.checked_add(1)?, deadline, trial_limit,
                solo_prepare_quota: trial_limit.checked_mul(128)?.checked_add(16)?,
                finalize_quota: 4 * PRODUCER_FINALIZE_FACTOR, audit_quota: 4 * AUDIT_INTERVAL_FACTOR })
        }
    }
    pub fn producer_release(self, count: usize, height: u32) -> Option<Interval> { self.timing.released(count, height) }
    /// count=(4j+3)*2^(h-2), j>=1. The 2-adic valuation identifies at most
    /// one disclosure height, so no height scan or ambiguous seed list is needed.
    pub fn disclosure(self, count: usize) -> Option<Interval> {
        if count == 0 { return None; }
        let shift = count.trailing_zeros(); let odd = count >> shift;
        if odd < 7 || odd % 4 != 3 { return None; }
        let height = shift.checked_add(2)?; let size = 1usize.checked_shl(height)?;
        let end = count.checked_sub(size / 2)?.checked_sub(size / 4)?;
        let interval = Interval { start: end.checked_sub(size)?, height };
        (self.window(interval)?.disclosure == Some(count)).then_some(interval)
    }
    pub fn audit_release(self, count: usize, height: u32) -> Option<Interval> {
        if height == 1 { self.producer_release(count, height) }
        else { self.disclosure(count.checked_sub(1)?).filter(|i| i.height == height) }
    }
    pub fn cover(self, count: usize) -> Vec<Interval> { self.timing.cover(count) }
    pub fn checkpoint(self, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
        crate::protocol::checkpoint_for_cover(&self.perfect.chronology().binding(), count, &self.cover(count), roots)
    }
    /// One shared preparation allowance for the entire append. Smaller-height
    /// active windows have earlier deadlines. Four units cover the pair job.
    pub fn prepare_step_limit(self, count: usize) -> usize {
        if count == 0 { return 0; }
        128 * usize::from(self.failure_bits) + 528 * (usize::BITS - count.leading_zeros()) as usize + 260
    }
    pub fn producer_step_limit(self, count: usize) -> u128 {
        self.prepare_step_limit(count) as u128
            + (4 * PRODUCER_FINALIZE_FACTOR) as u128 * u128::from(usize::BITS - count.leading_zeros())
    }
    pub fn audit_step_limit(self, count: usize) -> u128 {
        (4 * AUDIT_INTERVAL_FACTOR) as u128 * u128::from(usize::BITS - count.leading_zeros())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectScheduledAppendWork {
    pub scheduler: ScheduledAppendWork, pub disclosure: Option<PerfectSeedRelease>,
    pub source_run_allocations: usize, pub publication_root_reads: usize, pub recent_roots_written: usize,
}
#[derive(Debug)]
pub(crate) struct TimedRun<T> { pub interval: Interval, pub entries: Vec<T>, pub root: Hash }
#[derive(Debug)]
pub(crate) struct ReadyQueue<T> { pub slots: [Option<TimedRun<T>>; 4], head: usize, pub len: usize }
impl<T> Default for ReadyQueue<T> {
    fn default() -> Self { Self { slots: std::array::from_fn(|_| None), head: 0, len: 0 } }
}
impl<T> ReadyQueue<T> {
    pub fn push(&mut self, run: TimedRun<T>) -> Result<(), ArchiveError> {
        if self.len == 4 { return Err(ArchiveError::Invariant); }
        if self.len != 0 {
            let prior = self.slots[(self.head + self.len - 1) % 4].as_ref().ok_or(ArchiveError::Invariant)?;
            if prior.interval.height != run.interval.height || prior.interval.end() != Some(run.interval.start) { return Err(ArchiveError::Invariant); }
        }
        self.slots[(self.head + self.len) % 4] = Some(run); self.len += 1; Ok(())
    }
    pub fn pop(&mut self) -> Option<TimedRun<T>> {
        if self.len == 0 { return None; }
        let run = self.slots[self.head].take(); self.head = (self.head + 1) % 4; self.len -= 1; run
    }
    pub fn heap_bytes(&self) -> usize { self.slots.iter().flatten().map(|r| r.entries.capacity() * std::mem::size_of::<T>()).sum() }
}

#[cfg(test)]
#[path = "perfect_schedule_demand_tests.rs"]
mod demand_tests;
