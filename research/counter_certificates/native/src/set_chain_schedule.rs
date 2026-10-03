//! Geometry and service bounds for the event-driven all-set controllers.
//! The conditional demand model is checked separately from actual construction.
//! These bounds do not establish continued delivery for concrete SHA seeds.
use crate::{Interval, SetChainContext};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainServiceWindow {
    pub prepare_start: usize, pub disclosure: usize, pub finalize_start: usize, pub deadline: usize,
    pub trial_limit: usize, pub solo_prepare_quota: usize, pub finalize_quota: usize, pub audit_quota: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetChainSchedule { context: SetChainContext, failure_bits: u16 }
impl SetChainSchedule {
    /// The availability parameter changes private work/caps, not the already
    /// specified source-chain/root grammar or base-zero publication readiness.
    /// Source authentication and an eventual signing policy remain external.
    pub fn new(context: SetChainContext, failure_bits: u16) -> Option<Self> {
        (failure_bits > 0).then_some(Self { context, failure_bits })
    }
    pub fn context(self) -> SetChainContext { self.context }
    pub fn failure_bits(self) -> u16 { self.failure_bits }
    pub fn window(self, interval: Interval) -> Option<SetChainServiceWindow> {
        if interval.height == 0 { return None; }
        let end = interval.end()?; let mass = 1usize.checked_shl(interval.height)?;
        let deadline = end.checked_add(mass)?;
        let trial_limit = usize::from(self.failure_bits) + 2 * (usize::BITS - end.leading_zeros()) as usize + 2;
        let (prepare_start, disclosure) = if mass == 2 { (end.checked_add(1)?, end.checked_add(1)?) }
            else { (end.checked_add(mass / 2)?.checked_add(1)?, end.checked_add(mass / 2)?.checked_add(mass / 4)?) };
        Some(SetChainServiceWindow { prepare_start, disclosure, finalize_start: disclosure.checked_add(1)?, deadline,
            trial_limit, solo_prepare_quota: trial_limit.checked_mul(128)?.checked_add(28)?,
            finalize_quota: 920, audit_quota: 196 })
    }
    fn pair_before(self, count: usize) -> Option<Interval> {
        if count < 3 || count & 1 == 0 { return None; }
        let interval = Interval { start: count - 3, height: 1 };
        self.window(interval).filter(|w| w.disclosure == count).map(|_| interval)
    }
    /// At most two releases; entries are in ascending height. A pair and the
    /// larger job can start together. No scan of every potential height.
    pub fn prepare_releases(self, count: usize) -> [Option<Interval>; 2] {
        let larger = (|| {
            let before = count.checked_sub(1)?; if before == 0 { return None; }
            let shift = before.trailing_zeros(); if shift == 0 || before >> shift < 3 { return None; }
            let height = shift.checked_add(1)?; let mass = 1usize.checked_shl(height)?;
            let end = before.checked_sub(mass / 2)?;
            let interval = Interval { start: end.checked_sub(mass)?, height };
            self.window(interval).filter(|w| w.prepare_start == count).map(|_| interval)
        })();
        [self.pair_before(count), larger]
    }
    /// Two jobs can disclose on the same tick. For mass two and four their
    /// one-tick preparation windows can be identical; both demands count.
    pub fn disclosures(self, count: usize) -> [Option<Interval>; 2] {
        let larger = (|| {
            if count == 0 { return None; }
            let shift = count.trailing_zeros(); let odd = count >> shift;
            if odd < 7 || odd % 4 != 3 { return None; }
            let height = shift.checked_add(2)?; let mass = 1usize.checked_shl(height)?;
            let end = count.checked_sub(mass / 2)?.checked_sub(mass / 4)?;
            let interval = Interval { start: end.checked_sub(mass)?, height };
            self.window(interval).filter(|w| w.disclosure == count).map(|_| interval)
        })();
        [self.pair_before(count), larger]
    }
    pub fn audit_releases(self, count: usize) -> [Option<Interval>; 2] {
        count.checked_sub(1).map_or([None; 2], |prior| self.disclosures(prior))
    }
    /// Shared preparation candidate derived for grouped laminar windows,
    /// including BOTH jobs with an identical window, under the conditional
    /// independent-uniform-function/ geometric-domination premise.
    pub fn prepare_step_limit(self, count: usize) -> usize {
        if count == 0 { 0 } else { 128 * usize::from(self.failure_bits)
            + 540 * (usize::BITS - count.leading_zeros()) as usize + 256 }
    }
    pub fn producer_step_limit(self, count: usize) -> u128 {
        self.prepare_step_limit(count) as u128 + 920 * u128::from(usize::BITS - count.leading_zeros())
    }
    pub fn audit_step_limit(self, count: usize) -> u128 { 196 * u128::from(usize::BITS - count.leading_zeros()) }
}

#[cfg(test)]
#[path = "set_chain_schedule_tests.rs"]
mod tests;
