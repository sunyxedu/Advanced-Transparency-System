//! Original typed proofs from immutable mixed-node and snapshot pools. The
//! private lookup is clipped by the original snapshot; no source-range scan,
//! retained live run, newer checkpoint or rebuilt set participates in a query.
use super::*;
use crate::chronology::parent;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CappedArchiveQueryWork {
    pub chronology: SetChainQueryWork, pub lookup: HeadEpochLookupWork, pub snapshot: HeadEpochLookupWork,
    pub endpoint_source_reads: usize, pub endpoint_spans: usize, pub descriptor_hashes: usize,
    pub table_reads: usize, pub plain_steps: usize, pub full_steps: usize,
}
impl CappedArchiveQueryWork {
    pub fn hashes(self) -> usize { self.chronology.hashes() + self.lookup.hashes() + self.snapshot.hashes() + self.descriptor_hashes }
    pub fn hashed_bytes(self) -> u128 {
        self.chronology.hashed_bytes() + self.lookup.hashed_bytes() + self.snapshot.hashed_bytes()
            + self.descriptor_hashes as u128 * (b"ats-capped-chain/endpoint/v1\0".len() + 144) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.chronology.sha256_compressions() + self.lookup.sha256_compressions() + self.snapshot.sha256_compressions()
            + self.descriptor_hashes as u128 * (b"ats-capped-chain/endpoint/v1\0".len() as u128 + 144 + 9).div_ceil(64)
    }
}
fn vector<T>(length: usize, work: &mut CappedArchiveQueryWork) -> Result<Vec<T>> {
    let v = reserve(length)?; work.chronology.allocations += usize::from(v.capacity() > 0);
    work.chronology.capacity_bytes += v.capacity() * size_of::<T>(); Ok(v)
}
fn opening(table: &SetIntervalTable, key: &Hash, work: &mut CappedArchiveQueryWork) -> PackedSetOpening {
    let proof = table.open(key); work.chronology.endpoint_hashes += 1;
    for p in &proof.endpoints {
        work.chronology.opening_blocks += 1; work.chronology.opening_siblings += p.siblings.len();
        work.chronology.allocations += usize::from(p.siblings.capacity() > 0);
        work.chronology.capacity_bytes += p.siblings.capacity() * size_of::<Hash>();
    }
    proof
}
impl CappedChainArchive {
    fn endpoint(&self, count: usize, work: &mut CappedArchiveQueryWork) -> Result<CappedEndpoint> {
        let chronology = self.publisher.checkpoint(count)?;
        let frame = self.heads.frame(count)?;
        work.endpoint_source_reads += if count == 0 { 0 } else { 2 }; work.endpoint_spans += 1;
        frame.endpoint(chronology).ok_or(CappedArchiveError::Invariant)
    }
    pub fn checkpoint_with_work(&self, count: usize) -> Result<(Checkpoint, CappedArchiveQueryWork)> {
        let mut work = CappedArchiveQueryWork::default();
        let cp = self.endpoint(count, &mut work)?.checkpoint(self.context).ok_or(CappedArchiveError::Invariant)?;
        work.descriptor_hashes += 1; Ok((cp, work))
    }
    /// Includes one descriptor hash; use checkpoint_with_work for its ledger.
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint> { Ok(self.checkpoint_with_work(count)?.0) }
    fn source_leaf(&self, position: usize, work: &mut CappedArchiveQueryWork) -> Result<SetChainLeaf> {
        work.chronology.source_reads += 1; self.heads.leaf(position).ok_or(CappedArchiveError::OutsideSource)
    }
    fn node(&self, interval: Interval, work: &mut CappedArchiveQueryWork) -> Result<&StoredNode> {
        work.chronology.node_reads += 1; self.nodes.get(interval).ok_or(CappedArchiveError::Invariant)
    }
    fn table(&self, interval: Interval, id: NonZeroUsize, work: &mut CappedArchiveQueryWork) -> Result<&SetIntervalTable> {
        work.table_reads += 1;
        let table = self.tables.get(id.get() - 1).ok_or(CappedArchiveError::Invariant)?;
        if table.interval() != interval { return Err(CappedArchiveError::Invariant); } Ok(table)
    }
    fn kind(&self, interval: Interval, work: &mut CappedArchiveQueryWork) -> Result<CappedBranch> {
        if let Some(id) = self.node(interval, work)?.table {
            let set = self.table(interval, id, work)?.set().root(); work.full_steps += 1; Ok(CappedBranch::FullSet(set))
        } else { work.plain_steps += 1; Ok(CappedBranch::Plain) }
    }
    fn root(&self, interval: Interval, work: &mut CappedArchiveQueryWork) -> Result<Hash> {
        if interval.height == 0 {
            let leaf = self.source_leaf(interval.start, work)?; work.chronology.leaf_hashes += 1;
            leaf.hash(self.context.chain()).ok_or(CappedArchiveError::Invariant)
        } else { Ok(self.node(interval, work)?.root) }
    }
    /// Recreates only the selected seeds of FullSet nodes closed on that event.
    pub fn transcript(&self, count: usize) -> Result<(CappedArchiveAppend, CappedArchiveQueryWork)> {
        let (checkpoint, mut work) = self.checkpoint_with_work(count)?;
        let distinct = self.heads.frame(count)?.distinct;
        work.endpoint_source_reads += if count == 0 { 0 } else { 2 }; work.endpoint_spans += 1;
        let full = if count == 0 { 0 } else { count.trailing_zeros().min(distinct.ilog2()) };
        let mut seeds = vector(full as usize, &mut work)?;
        for height in 1..=full {
            let interval = Interval { start: count - (1usize << height), height }; work.chronology.geometry_intervals += 1;
            let CappedBranch::FullSet(set) = self.kind(interval, &mut work)? else { return Err(CappedArchiveError::Invariant); };
            seeds.push(SetChainSeed { interval, seed: set.seed });
        }
        Ok((CappedArchiveAppend { checkpoint, seeds }, work))
    }
    fn source_path(&self, interval: Interval, position: usize, work: &mut CappedArchiveQueryWork) -> Result<CappedSourceProof> {
        if interval.end().is_none_or(|end| position < interval.start || position >= end) { return Err(CappedArchiveError::OutsideSource); }
        let leaf = self.source_leaf(position, work)?; let mut path = vector(interval.height as usize, work)?;
        for height in 1..=interval.height {
            let parent = Interval { start: position & !((1usize << height) - 1), height };
            let (left, right) = parent.children().ok_or(CappedArchiveError::Invariant)?;
            let sibling = if position < right.start { right } else { left };
            path.push(CappedStep { branch: self.kind(parent, work)?, sibling: self.root(sibling, work)? });
            work.chronology.path_steps += 1;
        }
        Ok(CappedSourceProof { leaf, path })
    }
    fn owner_path(&self, interval: Interval, position: usize, work: &mut CappedArchiveQueryWork) -> Result<SetChainSourceProof> {
        if interval.end().is_none_or(|end| position < interval.start || position >= end) { return Err(CappedArchiveError::OutsideSource); }
        let leaf = self.source_leaf(position, work)?; let mut path = vector(interval.height as usize, work)?;
        for height in 1..=interval.height {
            let parent = Interval { start: position & !((1usize << height) - 1), height };
            let (left, right) = parent.children().ok_or(CappedArchiveError::Invariant)?;
            let sibling = if position < right.start { right } else { left };
            let CappedBranch::FullSet(set) = self.kind(parent, work)? else { return Err(CappedArchiveError::Invariant); };
            path.push(SetChainStep { set, sibling: self.root(sibling, work)? }); work.chronology.path_steps += 1;
        }
        Ok(SetChainSourceProof { leaf, path })
    }
    fn exclusion(&self, interval: Interval, key: &Hash, work: &mut CappedArchiveQueryWork) -> Result<SetChainExclusion> {
        work.chronology.exclusions += 1;
        if interval.height == 0 {
            let leaf = self.source_leaf(interval.start, work)?; work.chronology.key_comparisons += 1;
            if leaf.event.key == *key { return Err(CappedArchiveError::Present); }
            return Ok(SetChainExclusion::Leaf(leaf));
        }
        let id = self.node(interval, work)?.table.ok_or(CappedArchiveError::Invariant)?;
        let table = self.table(interval, id, work)?;
        let (candidate, lookup) = table.locate(key, |p| {
            work.chronology.source_reads += 1; self.heads.leaf(p).map(|v| v.event.key)
        }).ok_or(CappedArchiveError::Invariant)?;
        work.chronology.endpoint_hashes += lookup.key_hashes;
        work.chronology.representative_selects += lookup.representative_selects;
        work.chronology.inverse_forward_calls += lookup.inverse.forward_evaluations;
        work.chronology.inverse_mark_reads += lookup.inverse.mark_reads;
        work.chronology.inverse_shortcut_reads += lookup.inverse.shortcut_reads;
        let owner = match candidate {
            SetIntervalLookup::Unoccupied => None,
            SetIntervalLookup::Owner { position, key: other } => {
                work.chronology.key_comparisons += 1;
                if other == *key { return Err(CappedArchiveError::Present); }
                let source = self.owner_path(interval, position, work)?; work.chronology.key_comparisons += 1;
                if source.leaf.event.key != other { return Err(CappedArchiveError::Invariant); }
                Some(SetChainOwner { source, slot: opening(table, &other, work) })
            }
        };
        let (left, right) = interval.children().ok_or(CappedArchiveError::Invariant)?;
        Ok(SetChainExclusion::Branch { set: table.set().root(), children: [self.root(left, work)?, self.root(right, work)?],
            query: opening(table, key, work), owner })
    }
    fn prefix(&self, count: usize, start: usize, work: &mut CappedArchiveQueryWork) -> Result<Hash> {
        let (prefix, w) = self.publisher.prefix_before(count, start)?;
        work.chronology.prefix_record_reads += w.record_reads; Ok(prefix)
    }
    fn gap(&self, count: usize, key: &Hash, position: Option<usize>, work: &mut CappedArchiveQueryWork) -> Result<CappedGapProof> {
        let (start, next, anchor) = if let Some(position) = position {
            let interval = set_chain_anchor_interval(count, position).ok_or(CappedArchiveError::Invariant)?;
            work.chronology.anchor_inspections += interval.height as usize + 1;
            let leaf = self.source_leaf(position, work)?; let mut path = vector(interval.height as usize, work)?;
            for height in 1..=interval.height {
                let parent = Interval { start: position & !((1usize << height) - 1), height };
                let (left, right) = parent.children().ok_or(CappedArchiveError::Invariant)?;
                let branch = self.kind(parent, work)?;
                let sibling = if position < right.start { CappedGapSibling::Later(self.exclusion(right, key, work)?) }
                    else { CappedGapSibling::Earlier(self.root(left, work)?) };
                path.push(CappedGapStep { branch, sibling }); work.chronology.path_steps += 1;
            }
            (interval.start, interval.end().unwrap(), Some(CappedGapAnchor { leaf, path }))
        } else { (0, 0, None) };
        let prefix = self.prefix(count, start, work)?;
        let range = SetReadyRange::new(next, count, count).ok_or(CappedArchiveError::Invariant)?;
        let length = range.clone().count(); work.chronology.geometry_intervals += length;
        let mut later = vector(length, work)?;
        for i in range { work.chronology.geometry_intervals += 1; later.push(self.exclusion(i, key, work)?); }
        Ok(CappedGapProof { prefix, anchor, later })
    }
    fn query_for(&self, endpoint: CappedEndpoint, key: &Hash, head: Option<SetChainLeaf>, work: &mut CappedArchiveQueryWork)
        -> Result<CappedQueryProof>
    {
        let count = endpoint.chronology.count; let cut = endpoint.snapshot.cut;
        let claim = if let Some(head) = head.filter(|h| h.position >= cut) {
            CappedClaim::Recent(self.gap(count, key, Some(head.position), work)?)
        } else {
            let range = self.gap(count, key, cut.checked_sub(1), work)?;
            let (head, w) = self.heads.snapshot_query(count, key)?; work.snapshot = w;
            CappedClaim::Snapshot { range, head }
        };
        Ok(CappedQueryProof { endpoint, claim })
    }
    pub fn latest(&self, count: usize, key: &Hash) -> Result<(CappedQueryProof, CappedArchiveQueryWork)> {
        let mut work = CappedArchiveQueryWork::default(); let endpoint = self.endpoint(count, &mut work)?;
        let (head, lookup) = self.heads.lookup(count, key)?; work.lookup = lookup;
        Ok((self.query_for(endpoint, key, head, &mut work)?, work))
    }
    pub fn history(&self, count: usize, key: &Hash) -> Result<(CappedQueryProof, Vec<Occurrence>, CappedArchiveQueryWork)> {
        let mut work = CappedArchiveQueryWork::default(); let endpoint = self.endpoint(count, &mut work)?;
        let (values, lookup) = self.heads.history(count, key)?; work.lookup = lookup;
        let head = values.last().map(|v| self.source_leaf(v.position, &mut work)).transpose()?;
        Ok((self.query_for(endpoint, key, head, &mut work)?, values, work))
    }
    pub fn suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(CappedQueryProof, CappedArchiveQueryWork)> {
        if start > count { return Err(CappedArchiveError::OutsideHistory); }
        let mut work = CappedArchiveQueryWork::default(); let endpoint = self.endpoint(count, &mut work)?;
        let (head, lookup) = self.heads.lookup(count, key)?; work.lookup = lookup;
        if head.is_some_and(|h| h.position >= start) { return Err(CappedArchiveError::Present); }
        Ok((self.query_for(endpoint, key, head, &mut work)?, work))
    }
    pub fn source(&self, count: usize, position: usize) -> Result<(CappedSourceQuery, CappedArchiveQueryWork)> {
        let mut work = CappedArchiveQueryWork::default(); let endpoint = self.endpoint(count, &mut work)?;
        let interval = set_chain_anchor_interval(count, position).ok_or(CappedArchiveError::OutsideSource)?;
        work.chronology.anchor_inspections += interval.height as usize + 1;
        let prefix = self.prefix(count, interval.start, &mut work)?;
        let source = self.source_path(interval, position, &mut work)?;
        let range = SetReadyRange::new(interval.end().unwrap(), count, count).unwrap();
        let length = range.clone().count(); work.chronology.geometry_intervals += length;
        let mut later_roots = vector(length, &mut work)?;
        for i in range { work.chronology.geometry_intervals += 1; later_roots.push(self.root(i, &mut work)?); }
        Ok((CappedSourceQuery { endpoint, source: CappedOriginalSourceProof { prefix, source, later_roots } }, work))
    }
    pub fn extension(&self, old: usize, new: usize) -> Result<(CappedExtensionProof, CappedArchiveQueryWork)> {
        if old > new { return Err(CappedArchiveError::OutsideHistory); }
        let mut work = CappedArchiveQueryWork::default();
        let old_endpoint = self.endpoint(old, &mut work)?; let new_endpoint = self.endpoint(new, &mut work)?;
        let prior = SetReadyRange::new(0, old, old).unwrap(); let suffix = SetReadyRange::new(old, new, new).unwrap();
        let a = prior.clone().count(); let c = suffix.clone().count(); let b = SetReadyRange::new(0, new, new).unwrap().count();
        let merges = (a + c).checked_sub(b).ok_or(CappedArchiveError::Invariant)?;
        work.chronology.geometry_intervals += a + c + b;
        let mut old_roots = vector(a, &mut work)?; let mut suffix_roots = vector(c, &mut work)?;
        let mut merge_branches = vector(merges, &mut work)?; let mut stack = vector(a + c, &mut work)?;
        for (i, old_part) in prior.map(|i| (i, true)).chain(suffix.map(|i| (i, false))) {
            work.chronology.geometry_intervals += 1; let root = self.root(i, &mut work)?;
            if old_part { old_roots.push(root); } else { suffix_roots.push(root); }
            stack.push(i);
            while stack.len() >= 2 {
                work.chronology.parent_checks += 1; let n = stack.len();
                let Some(p) = parent(stack[n - 2], stack[n - 1]) else { break; };
                if !set_chain_ready_at(p).is_some_and(|at| at <= new) { break; }
                merge_branches.push(self.kind(p, &mut work)?); stack.truncate(n - 2); stack.push(p);
            }
        }
        if merge_branches.len() != merges { return Err(CappedArchiveError::Invariant); }
        Ok((CappedExtensionProof { old: old_endpoint, new: new_endpoint,
            chronology: CappedOriginalExtensionProof { old_roots, suffix_roots, merge_branches } }, work))
    }
}
