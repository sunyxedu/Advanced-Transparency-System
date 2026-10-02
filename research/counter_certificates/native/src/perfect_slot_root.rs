use super::*;
use crate::{WideCounterRootBuilder, WideCounterRootWork};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectSlotRootWork {
    /// Only graph fields are populated; no packed trees or pivot select index.
    pub assignment: PerfectSlotBuildWork,
    pub orientation: WideCounterRootWork, pub counters: WideCounterRootWork,
    /// Actual component vector capacities, excluding borrowed key/count input,
    /// stack locals, allocator metadata and any enclosing replay frontier.
    pub assignment_peak_heap_bytes: usize, pub peak_heap_bytes: usize,
}
impl PerfectSlotRootWork {
    pub fn hashes(self) -> usize { self.assignment.hashes() + self.orientation.encoding.hashes() + self.counters.encoding.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.assignment.hashed_bytes() + self.orientation.encoding.hashed_bytes + self.counters.encoding.hashed_bytes }
    pub fn sha256_compressions(self) -> u128 {
        self.assignment.sha256_compressions() + self.orientation.encoding.sha256_compressions + self.counters.encoding.sha256_compressions
    }
}

impl PerfectSlotRoot {
    /// Reconstruct one explicitly seeded root directly from source-derived
    /// sorted keys/counts. No proof trees, packed bit arrays or query helpers
    /// are built or retained. Cyclic trials return None and their work.
    pub fn attempt(entries: &[(Hash, usize)], seed: Hash) -> Result<(Option<Self>, PerfectSlotRootWork), PerfectSlotError> {
        let AssignmentTrial { assignment, work: graph, peak_heap_bytes } = assign(entries, seed)?;
        let mut work = PerfectSlotRootWork { assignment: graph, assignment_peak_heap_bytes: peak_heap_bytes,
            peak_heap_bytes, ..Default::default() };
        let Some(Assignment { values, counts, total }) = assignment else { return Ok((None, work)); };
        let orientation_total = values.iter().sum();
        let count_capacity = counts.capacity() * size_of::<usize>();
        let mut orientation = WideCounterRootBuilder::new(values, orientation_total, 256).map_err(PerfectSlotError::CounterBuild)?;
        // ReserveStack is the only counter-builder allocation; measuring after
        // it includes the maximum input-plus-frame capacities, before release.
        orientation.advance(1).map_err(PerfectSlotError::CounterBuild)?;
        work.peak_heap_bytes = work.peak_heap_bytes.max(count_capacity + orientation.heap_bytes());
        orientation.advance(usize::MAX).map_err(PerfectSlotError::CounterBuild)?;
        work.orientation = orientation.work(); let orientation = orientation.finish().map_err(PerfectSlotError::CounterBuild)?;
        let mut counters = WideCounterRootBuilder::new(counts, total, 256).map_err(PerfectSlotError::CounterBuild)?;
        counters.advance(1).map_err(PerfectSlotError::CounterBuild)?;
        work.peak_heap_bytes = work.peak_heap_bytes.max(counters.heap_bytes());
        counters.advance(usize::MAX).map_err(PerfectSlotError::CounterBuild)?;
        work.counters = counters.work(); let counters = counters.finish().map_err(PerfectSlotError::CounterBuild)?;
        Ok((Some(Self { distinct: entries.len(), seed, orientation, counters }), work))
    }
}
