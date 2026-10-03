//! Original queries use immutable node/helper slots and bounded posting views.
//! No retained live run or source-range scan participates in proof generation.
use super::*;
use crate::chronology::parent;

fn vector<T>(length: usize, work: &mut SetChainQueryWork) -> Result<Vec<T>> {
    let v = reserve(length)?; work.allocations += usize::from(v.capacity() > 0);
    work.capacity_bytes += v.capacity() * size_of::<T>(); Ok(v)
}
fn opening(table: &SetIntervalTable, key: &Hash, work: &mut SetChainQueryWork) -> PackedSetOpening {
    let proof = table.open(key); work.endpoint_hashes += 1;
    for p in &proof.endpoints {
        work.opening_blocks += 1; work.opening_siblings += p.siblings.len();
        work.allocations += usize::from(p.siblings.capacity() > 0); work.capacity_bytes += p.siblings.capacity() * size_of::<Hash>();
    }
    proof
}
impl SetChainArchive {
    /// Recreate original selected-seed disclosures from immutable node slots.
    /// Caller-retained transcript copies are not required for later replay.
    pub fn transcript(&self, count: usize) -> Result<(SetChainAppend, SetChainQueryWork)> {
        let checkpoint = self.checkpoint(count)?; let mut work = SetChainQueryWork::default();
        let closed = if count == 0 { 0 } else { count.trailing_zeros() as usize };
        let mut seeds = vector(closed, &mut work)?;
        for height in 1..=closed as u32 {
            let interval = Interval { start: count - (1usize << height), height }; work.geometry_intervals += 1;
            seeds.push(SetChainSeed { interval, seed: self.node(interval, &mut work)?.table.set().root().seed });
        }
        Ok((SetChainAppend { checkpoint, seeds }, work))
    }
    fn source_leaf(&self, position: usize, work: &mut SetChainQueryWork) -> Result<SetChainLeaf> {
        work.source_reads += 1;
        Ok(self.source.get(position).ok_or(SetChainArchiveError::OutsideSource)?.leaf(position))
    }
    fn node(&self, interval: Interval, work: &mut SetChainQueryWork) -> Result<&StoredNode> {
        work.node_reads += 1; self.nodes.get(interval).ok_or(SetChainArchiveError::Invariant)
    }
    fn root(&self, interval: Interval, work: &mut SetChainQueryWork) -> Result<Hash> {
        if interval.height == 0 {
            let leaf = self.source_leaf(interval.start, work)?; work.leaf_hashes += 1;
            leaf.hash(self.context).ok_or(SetChainArchiveError::Invariant)
        } else { Ok(self.node(interval, work)?.root) }
    }
    fn positions(&self, count: usize, key: &Hash, work: &mut SetChainQueryWork) -> Result<Positions<'_>> {
        self.checkpoint(count)?;
        if count == 0 { return Ok(Positions::empty()); }
        let (positions, branches) = self.directory.get(key);
        work.directory_branches += branches; work.key_comparisons += usize::from(self.directory.distinct() > 0);
        let bounded = positions.prefix(count);
        let end = bounded.partition_point(|&p| { work.posting_comparisons += 1; p < count });
        Ok(bounded.prefix(end))
    }
    fn source_path(&self, interval: Interval, position: usize, work: &mut SetChainQueryWork) -> Result<SetChainSourceProof> {
        if interval.end().is_none_or(|end| position < interval.start || position >= end) { return Err(SetChainArchiveError::OutsideSource); }
        let leaf = self.source_leaf(position, work)?; let mut path = vector(interval.height as usize, work)?;
        for height in 1..=interval.height {
            let parent = Interval { start: position & !((1usize << height) - 1), height };
            let (left, right) = parent.children().ok_or(SetChainArchiveError::Invariant)?;
            let sibling = if position < right.start { right } else { left };
            let set = self.node(parent, work)?.table.set().root();
            path.push(SetChainStep { set, sibling: self.root(sibling, work)? }); work.path_steps += 1;
        }
        Ok(SetChainSourceProof { leaf, path })
    }
    fn exclusion(&self, interval: Interval, key: &Hash, work: &mut SetChainQueryWork) -> Result<SetChainExclusion> {
        work.exclusions += 1;
        if interval.height == 0 {
            let leaf = self.source_leaf(interval.start, work)?;
            work.key_comparisons += 1;
            if leaf.event.key == *key { return Err(SetChainArchiveError::Present); }
            return Ok(SetChainExclusion::Leaf(leaf));
        }
        let table = &self.node(interval, work)?.table;
        let (candidate, lookup) = table.locate(key, |p| {
            work.source_reads += 1; self.source.get(p).map(|entry| entry.event.key)
        }).ok_or(SetChainArchiveError::Invariant)?;
        work.endpoint_hashes += lookup.key_hashes; work.representative_selects += lookup.representative_selects;
        work.inverse_forward_calls += lookup.inverse.forward_evaluations;
        work.inverse_mark_reads += lookup.inverse.mark_reads; work.inverse_shortcut_reads += lookup.inverse.shortcut_reads;
        let owner = match candidate {
            SetIntervalLookup::Unoccupied => None,
            SetIntervalLookup::Owner { position, key: other } => {
                work.key_comparisons += 1;
                if other == *key { return Err(SetChainArchiveError::Present); }
                let source = self.source_path(interval, position, work)?;
                work.key_comparisons += 1;
                if source.leaf.event.key != other { return Err(SetChainArchiveError::Invariant); }
                Some(SetChainOwner { source, slot: opening(table, &other, work) })
            }
        };
        let (left, right) = interval.children().ok_or(SetChainArchiveError::Invariant)?;
        Ok(SetChainExclusion::Branch { set: table.set().root(), children: [self.root(left, work)?, self.root(right, work)?],
            query: opening(table, key, work), owner })
    }
    fn prefix(&self, count: usize, start: usize, work: &mut SetChainQueryWork) -> Result<Hash> {
        let (prefix, w) = self.publisher.prefix_before(count, start)?; work.prefix_record_reads += w.record_reads; Ok(prefix)
    }
    fn gap(&self, count: usize, key: &Hash, latest: Option<usize>, work: &mut SetChainQueryWork) -> Result<SetGapProof> {
        let (start, next, anchor) = if let Some(position) = latest {
            let interval = set_chain_anchor_interval(count, position).ok_or(SetChainArchiveError::Invariant)?;
            work.anchor_inspections += interval.height as usize + 1;
            let leaf = self.source_leaf(position, work)?; let mut path = vector(interval.height as usize, work)?;
            for height in 1..=interval.height {
                let parent = Interval { start: position & !((1usize << height) - 1), height };
                let (left, right) = parent.children().ok_or(SetChainArchiveError::Invariant)?;
                let set = self.node(parent, work)?.table.set().root();
                let sibling = if position < right.start { SetGapSibling::Later(self.exclusion(right, key, work)?) }
                    else { SetGapSibling::Earlier(self.root(left, work)?) };
                path.push(SetGapStep { set, sibling }); work.path_steps += 1;
            }
            (interval.start, interval.end().unwrap(), Some(SetGapAnchor { leaf, path }))
        } else { (0, 0, None) };
        let prefix = self.prefix(count, start, work)?;
        let range = SetReadyRange::new(next, count, count).ok_or(SetChainArchiveError::Invariant)?;
        let length = range.clone().count(); work.geometry_intervals += length;
        let mut later = vector(length, work)?;
        for interval in range { work.geometry_intervals += 1; later.push(self.exclusion(interval, key, work)?); }
        Ok(SetGapProof { prefix, anchor, later })
    }
    /// Accepted-query work only; endpoint certification and output serialization
    /// are separate. Directory lookup is bounded by digest width, not log D.
    pub fn latest(&self, count: usize, key: &Hash) -> Result<(SetGapProof, SetChainQueryWork)> {
        let mut work = SetChainQueryWork::default(); let last = self.positions(count, key, &mut work)?.last().copied();
        Ok((self.gap(count, key, last, &mut work)?, work))
    }
    pub fn history(&self, count: usize, key: &Hash) -> Result<(SetGapProof, Vec<Occurrence>, SetChainQueryWork)> {
        let mut work = SetChainQueryWork::default(); let positions = self.positions(count, key, &mut work)?;
        let proof = self.gap(count, key, positions.last().copied(), &mut work)?;
        let mut values = vector(positions.len(), &mut work)?;
        for &position in positions.iter() {
            let leaf = self.source_leaf(position, &mut work)?;
            work.key_comparisons += 1;
            if leaf.event.key != *key { return Err(SetChainArchiveError::Invariant); }
            values.push(Occurrence { position, record: leaf.event.record }); work.output_records += 1;
        }
        Ok((proof, values, work))
    }
    pub fn suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(SetGapProof, SetChainQueryWork)> {
        if start > count { return Err(SetChainArchiveError::OutsideHistory); }
        let mut work = SetChainQueryWork::default(); let last = self.positions(count, key, &mut work)?.last().copied();
        if last.is_some_and(|p| p >= start) { return Err(SetChainArchiveError::Present); }
        Ok((self.gap(count, key, last, &mut work)?, work))
    }
    pub fn source(&self, count: usize, position: usize) -> Result<(SetOriginalSourceProof, SetChainQueryWork)> {
        self.checkpoint(count)?;
        let interval = set_chain_anchor_interval(count, position).ok_or(SetChainArchiveError::OutsideSource)?;
        let mut work = SetChainQueryWork { anchor_inspections: interval.height as usize + 1, ..Default::default() };
        let prefix = self.prefix(count, interval.start, &mut work)?;
        let source = self.source_path(interval, position, &mut work)?;
        let range = SetReadyRange::new(interval.end().unwrap(), count, count).unwrap();
        let length = range.clone().count(); work.geometry_intervals += length;
        let mut later_roots = vector(length, &mut work)?;
        for i in range { work.geometry_intervals += 1; later_roots.push(self.root(i, &mut work)?); }
        Ok((SetOriginalSourceProof { prefix, source, later_roots }, work))
    }
    pub fn extension(&self, old: usize, new: usize) -> Result<(SetOriginalExtensionProof, SetChainQueryWork)> {
        self.checkpoint(old)?; self.checkpoint(new)?;
        if old > new { return Err(SetChainArchiveError::OutsideHistory); }
        let prior = SetReadyRange::new(0, old, old).unwrap(); let suffix = SetReadyRange::new(old, new, new).unwrap();
        let a = prior.clone().count(); let c = suffix.clone().count(); let b = SetReadyRange::new(0, new, new).unwrap().count();
        let merges = (a + c).checked_sub(b).ok_or(SetChainArchiveError::Invariant)?;
        let mut work = SetChainQueryWork { geometry_intervals: a + c + b, ..Default::default() };
        let mut old_roots = vector(a, &mut work)?; let mut suffix_roots = vector(c, &mut work)?;
        let mut merge_sets = vector(merges, &mut work)?; let mut stack = vector(a + c, &mut work)?;
        for (interval, old_part) in prior.map(|i| (i, true)).chain(suffix.map(|i| (i, false))) {
            work.geometry_intervals += 1; let root = self.root(interval, &mut work)?;
            if old_part { old_roots.push(root); } else { suffix_roots.push(root); }
            stack.push(interval);
            while stack.len() >= 2 {
                work.parent_checks += 1; let n = stack.len();
                let Some(p) = parent(stack[n - 2], stack[n - 1]) else { break; };
                if !set_chain_ready_at(p).is_some_and(|at| at <= new) { break; }
                merge_sets.push(self.node(p, &mut work)?.table.set().root()); stack.truncate(n - 2); stack.push(p);
            }
        }
        if merge_sets.len() != merges { return Err(SetChainArchiveError::Invariant); }
        Ok((SetOriginalExtensionProof { old_roots, suffix_roots, merge_sets }, work))
    }
}
