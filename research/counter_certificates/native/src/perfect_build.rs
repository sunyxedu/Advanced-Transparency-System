use super::*;

// Keep actual partial work even when the sampler unwinds. The job already
// poisons itself before invoking that callback; this guard records its ledger
// on successful completion, ordinary error and stack unwinding alike.
struct WorkGuard<'a> { job: &'a mut PerfectIntervalJob, work: &'a mut PerfectWork }
impl Drop for WorkGuard<'_> { fn drop(&mut self) { *self.work += self.job.work(); } }

impl PerfectArchive {
    pub(super) fn combine(&mut self, left: Run, right: Run, seed: &mut impl FnMut(Interval, usize) -> Option<Hash>)
        -> Result<Run, PerfectArchiveError>
    {
        let interval = crate::chronology::parent(left.interval, right.interval).ok_or(PerfectArchiveError::Invariant)?;
        let before = left.before; let children = [left.root, right.root];
        let mut job = PerfectIntervalJob::new(self.context, interval, left.entries, right.entries, children, self.max_trials)?;
        {
            let guard = WorkGuard { job: &mut job, work: &mut self.work };
            guard.job.advance_prepare(&self.directory, usize::MAX, seed)?;
            guard.job.advance_finalize(&self.events, &self.directory, usize::MAX)?;
        }
        let product = job.finish()?;
        let root = match &product.node { PerfectNodeProduct::Terminal { root, .. } | PerfectNodeProduct::Small { root, .. } => *root,
            PerfectNodeProduct::Large(node) => node.root };
        let entries = self.accept_product(interval, product)?;
        Ok(Run { interval, entries, root, before })
    }
    pub(super) fn accept_product(&mut self, interval: Interval, product: PerfectIntervalProduct) -> Result<Vec<RunEntry>, PerfectArchiveError> {
        // Pool insertion is separate from interval service. Small copying is
        // bounded by the pinned <=4-key limit; segmented descriptor growth is
        // reported by storage, as for every other archive pool insertion.
        let reference = match product.node {
            PerfectNodeProduct::Terminal { kind, root } => {
                let reference = NodeRef::new(self.terminals.len(), kind)?;
                self.work.storage += self.terminals.push(root)?; reference
            }
            PerfectNodeProduct::Small { root, header, entries } => {
                let reference = NodeRef::new(self.small.len(), SMALL)?; let start = self.small_entries.len(); let count = entries.len();
                for entry in entries { self.work.storage += self.small_entries.push(entry)?; }
                self.work.storage += self.small.push(SmallNode { root, header, start, count })?; reference
            }
            PerfectNodeProduct::Large(node) => {
                let reference = NodeRef::new(self.large.len(), LARGE)?;
                self.work.storage += self.large.push(node)?; reference
            }
        };
        self.nodes.publish(interval, reference)?;
        Ok(product.entries)
    }
}
