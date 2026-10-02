use super::*;

fn reserved<T>(count: usize) -> Result<Vec<T>, PerfectArchiveError> {
    capacity::<T>(count)?;
    let mut result = Vec::new(); result.try_reserve_exact(count).map_err(|_| PerfectArchiveError::Allocation)?;
    Ok(result)
}

impl Batch {
    fn build(context: PerfectContext, interval: Interval, entries: Vec<Group>, events: &Segments<Event>, work: &mut PerfectWork)
        -> Result<(Self, Hash), PerfectArchiveError>
    {
        fn walk(context: PerfectContext, interval: Interval, groups: &[Group], events: &Segments<Event>,
            hashes: &mut Vec<Hash>, work: &mut PerfectWork) -> Result<Hash, PerfectArchiveError>
        {
            if groups.len() == 1 {
                let (entry, reads) = source_entry(events, groups[0])?;
                work.source_event_reads += reads; work.batch_hashes += 1;
                return Ok(perfect_batch_leaf(context, interval, entry));
            }
            let mid = groups.len() / 2;
            let left = walk(context, interval, &groups[..mid], events, hashes, work)?;
            let right = walk(context, interval, &groups[mid..], events, hashes, work)?;
            let root = perfect_batch_branch(context, interval, [left, right]);
            work.batch_hashes += 1; hashes.push(root); Ok(root)
        }
        let mut hashes = reserved(entries.len().saturating_sub(1))?;
        let root = if entries.is_empty() { [0; 32] } else { walk(context, interval, &entries, events, &mut hashes, work)? };
        Ok((Self { entries, hashes }, root))
    }
}

impl PerfectArchive {
    fn run_key(&mut self, entry: RunEntry) -> Result<Hash, PerfectArchiveError> {
        self.work.run_key_reads += 1;
        self.directory.at(entry.posting).map(|(key, _)| key).ok_or(PerfectArchiveError::Invariant)
    }
    fn merge_entries(&mut self, interval: Interval, left: Vec<RunEntry>, right: Vec<RunEntry>)
        -> Result<Vec<RunEntry>, PerfectArchiveError>
    {
        let count = left.len().checked_add(right.len()).ok_or(PerfectArchiveError::SizeOverflow)?;
        let mut entries = reserved(count)?; let (mut a, mut b) = (0, 0);
        while a < left.len() || b < right.len() {
            let entry = if a == left.len() { let value = right[b]; b += 1; value }
            else if b == right.len() { let value = left[a]; a += 1; value }
            else {
                let x = self.run_key(left[a])?; let y = self.run_key(right[b])?;
                match x.cmp(&y) {
                    std::cmp::Ordering::Less => { let value = left[a]; a += 1; value }
                    std::cmp::Ordering::Greater => { let value = right[b]; b += 1; value }
                    std::cmp::Ordering::Equal => {
                        if left[a].posting != right[b].posting { return Err(PerfectArchiveError::Invariant); }
                        let group = join_groups(&self.context.chronology().binding(), &x, left[a].group, right[b].group)?;
                        if group.birth() != Some(interval) { return Err(PerfectArchiveError::Invariant); }
                        self.work.group_joins += 1;
                        let value = RunEntry { group, posting: left[a].posting }; a += 1; b += 1; value
                    }
                }
            };
            self.work.merged_keys += 1; entries.push(entry);
        }
        Ok(entries)
    }
    pub(super) fn combine(&mut self, left: Run, right: Run, seed: &mut impl FnMut(Interval, usize) -> Option<Hash>)
        -> Result<Run, PerfectArchiveError>
    {
        let interval = crate::chronology::parent(left.interval, right.interval).ok_or(PerfectArchiveError::Invariant)?;
        let before = left.before; let children = [left.root, right.root];
        let entries = self.merge_entries(interval, left.entries, right.entries)?;
        let distinct = entries.len(); if distinct == 0 { return Err(PerfectArchiveError::Invariant); }
        let (reference, root) = if distinct == 1 {
            let root = entries[0].group.hash; self.work.single_nodes += 1;
            let reference = NodeRef::new(self.terminals.len(), SINGLE)?;
            self.work.storage += self.terminals.push(root)?; (reference, root)
        } else if interval.height == 1 {
            let root = shared_branch(self.context.chronology(), interval, SharedLabel::Indexed([0; 32]), children)
                .ok_or(PerfectArchiveError::Invariant)?;
            self.work.pair_nodes += 1; self.work.chronology_hashes += 1;
            let reference = NodeRef::new(self.terminals.len(), PAIR)?;
            self.work.storage += self.terminals.push(root)?; (reference, root)
        } else if distinct <= usize::from(self.context.small().max_keys()) {
            let mut catalog = reserved(distinct)?;
            for entry in &entries {
                let (value, reads) = source_entry(&self.events, entry.group)?;
                self.work.source_event_reads += reads; catalog.push(value);
            }
            let header = small_catalog_digest(self.context.small(), interval, &catalog).ok_or(PerfectArchiveError::Invariant)?;
            let root = shared_branch(self.context.chronology(), interval, SharedLabel::Indexed(header), children)
                .ok_or(PerfectArchiveError::Invariant)?;
            self.work.small_nodes += 1; self.work.header_hashes += 1; self.work.chronology_hashes += 1;
            let reference = NodeRef::new(self.small.len(), SMALL)?; let start = self.small_entries.len();
            for entry in &entries { self.work.storage += self.small_entries.push(SmallEntry { posting: entry.posting, hash: entry.group.hash })?; }
            self.work.storage += self.small.push(SmallNode { root, header, start, count: distinct })?;
            (reference, root)
        } else {
            let node = self.build_large(interval, &entries, children, seed)?; let root = node.root;
            let reference = NodeRef::new(self.large.len(), LARGE)?;
            self.work.storage += self.large.push(node)?; self.work.large_nodes += 1; (reference, root)
        };
        self.nodes.publish(interval, reference)?;
        Ok(Run { interval, entries, root, before })
    }
    fn build_large(&mut self, interval: Interval, entries: &[RunEntry], children: [Hash; 2],
        seed: &mut impl FnMut(Interval, usize) -> Option<Hash>) -> Result<LargeNode, PerfectArchiveError>
    {
        let distinct = entries.len(); let size = interval.end().ok_or(PerfectArchiveError::InvalidInterval)? - interval.start;
        let mut counts = reserved(distinct)?;
        for &entry in entries { counts.push((self.run_key(entry)?, entry.group.count)); }
        let mut table = None;
        for attempt in 0..self.max_trials {
            self.work.seed_requests += 1;
            let seed = seed(interval, attempt).ok_or(PerfectArchiveError::SeedUnavailable)?;
            let mut job = PerfectSlotJob::new(std::mem::take(&mut counts), seed, PerfectSlotMode::Table)?;
            job.advance_graph(usize::MAX)?;
            if job.is_cyclic() {
                self.work.slot_trial(job.work()); self.work.cyclic_trials += 1;
                counts = job.into_retry_input()?;
            } else {
                job.advance_encoding(usize::MAX)?; self.work.slot_trial(job.work());
                let PerfectSlotProduct::Table(value) = job.finish()? else { return Err(PerfectArchiveError::Invariant); };
                table = Some(value); break;
            }
        }
        let table = table.ok_or(PerfectArchiveError::TrialLimit)?; drop(counts);
        let mut marks = reserved(size.div_ceil(64))?; marks.resize(size.div_ceil(64), 0u64);
        self.work.representative_words += marks.len();
        for entry in entries {
            let first = entry.group.first.checked_sub(interval.start).filter(|&i| i < size).ok_or(PerfectArchiveError::Invariant)?;
            let bit = 1 << (first % 64);
            if marks[first / 64] & bit != 0 { return Err(PerfectArchiveError::Invariant); }
            marks[first / 64] |= bit; self.work.representative_marks += 1;
        }
        let mut first = reserved(distinct)?;
        for (i, &word) in marks.iter().enumerate() {
            self.work.representative_word_reads += 1; let mut word = word;
            while word != 0 { first.push(i * 64 + word.trailing_zeros() as usize); word &= word - 1; }
        }
        drop(marks);
        let (representatives, select_work) = SelectIndex::new_owned(size, first).map_err(|_| PerfectArchiveError::Invariant)?;
        self.work.representative_select_steps += select_work.steps;
        let mut inverse = ImplicitInverseBuilder::new(distinct, interval.height as usize)?;
        inverse.advance(usize::MAX, |i| {
            let position = interval.start.checked_add(representatives.select(i)?)?;
            let event = self.events.get(position)?;
            self.work.source_event_reads += 1; self.work.inverse_forward_calls += 1;
            table.ordinal(&event.key)
        })?;
        let inverse_work = inverse.work();
        self.work.inverse_steps += inverse_work.steps; self.work.inverse_allocations += inverse_work.allocations;
        self.work.peak_inverse_heap_bytes = self.work.peak_inverse_heap_bytes.max(inverse_work.peak_heap_bytes);
        if inverse_work.build.forward_evaluations != distinct { return Err(PerfectArchiveError::Invariant); }
        let inverse = inverse.finish()?;
        let born = entries.iter().filter(|entry| entry.group.birth() == Some(interval)).count();
        let mut groups = reserved(born)?;
        for entry in entries { if entry.group.birth() == Some(interval) { groups.push(entry.group); } }
        self.work.large_birth_entries += born;
        let (batch, batch_root) = Batch::build(self.context, interval, groups, &self.events, &mut self.work)?;
        let value = PerfectHeader { slots: table.root(), births: born, batch: batch_root };
        let header = value.hash(self.context, interval).ok_or(PerfectArchiveError::Invariant)?; self.work.header_hashes += 2;
        let root = shared_branch(self.context.chronology(), interval, SharedLabel::Indexed(header), children)
            .ok_or(PerfectArchiveError::Invariant)?; self.work.chronology_hashes += 1;
        Ok(LargeNode { root, header, table, batch, representatives, inverse })
    }
}
