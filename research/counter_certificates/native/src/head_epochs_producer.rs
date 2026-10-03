use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadEpochProducerWork {
    pub chain: HeadEpochHashWork, pub capture: HeadCaptureWork, pub snapshots: HeadSnapshotStoreWork,
    pub previous_source_reads: usize, pub captured_source_reads: usize, pub source_key_comparisons: usize,
    pub source_storage: SegmentWork, pub posting_storage: SegmentWork, pub posting_tail_allocations: usize,
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    fn event(position: usize, label: u8) -> Event {
        Event { key: [label; 32], record: crate::set_chain_oracle::hash(&[b"epoch-failure", &(position as u64).to_be_bytes()]) }
    }
    #[test]
    fn missing_retained_counts_are_errors_and_failed_appends_preserve_original_snapshot_queries() {
        let context = SetChainContext::new([181; 32]); let mut p = HeadEpochProducer::new(context).unwrap();
        for i in 0..12 { p.append(event(i, (i % 2) as u8)).unwrap(); }
        let original = p.frame(8).unwrap(); let proof = p.snapshot_query(8, &[0; 32]).unwrap();
        assert!(verify_head_snapshot(context, original.snapshot, &[0; 32], &proof.0).unwrap().is_some());
        // Lose a retained posting prefix: never reinterpret it as true absence.
        let saved = std::mem::replace(&mut p.postings, Segments::default());
        assert_eq!(p.lookup(8, &[0; 32]), Err(HeadEpochError::Invariant)); p.postings = saved;
        // Lose the current private directory while the snapshot says c_s>0.
        let saved = std::mem::replace(&mut p.heads, HeadCapture::new());
        assert_eq!(p.lookup(8, &[0; 32]), Err(HeadEpochError::Invariant)); p.heads = saved;
        // An ID after the missing posting table forces append failure before
        // source publication. Already completed source/snapshot pools survive.
        p.postings = Segments::default();
        assert_eq!(p.append(event(12, 1)), Err(HeadEpochError::Invariant));
        assert_eq!(p.current(), Err(HeadEpochError::Failed));
        assert_eq!(p.lookup(8, &[0; 32]), Err(HeadEpochError::Failed));
        assert_eq!(p.append(event(12, 0)), Err(HeadEpochError::Failed));
        assert_eq!(p.len(), 12); assert!(p.leaf(12).is_none());
        assert_eq!(p.frame(8).unwrap(), original); assert_eq!(p.snapshot_query(8, &[0; 32]).unwrap(), proof);
        eprintln!("head epoch producer failures: missing_counts_or_directory=2 append_or_poisoned_calls=4 old_snapshot_preserved=1");
    }
}
impl HeadEpochProducerWork {
    pub fn hashes(self) -> usize { self.chain.hashes() + self.snapshots.build.hashes.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.chain.hashed_bytes() + self.snapshots.build.hashes.hashed_bytes() }
    pub fn sha256_compressions(self) -> u128 { self.chain.sha256_compressions() + self.snapshots.build.hashes.sha256_compressions() }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadEpochProducerMemory {
    pub source_events: usize, pub distinct: usize, pub source_heap_bytes: usize, pub posting_heap_bytes: usize,
    pub capture: HeadCaptureMemory, pub snapshots: HeadSnapshotStoreMemory, pub header_bytes: usize,
}
impl HeadEpochProducerMemory { pub fn heap_bytes(self) -> usize {
    self.source_heap_bytes + self.posting_heap_bytes + self.capture.heap_bytes() + self.snapshots.heap_bytes()
} }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadEpochLookupWork {
    pub directory: HeadCaptureLookupWork, pub snapshot: HeadSnapshotQueryWork,
    pub source_reads: usize, pub source_key_comparisons: usize, pub snapshot_descriptors: usize, pub posting_reads: usize,
    pub posting_comparisons: usize, pub posting_search_width: usize, pub current_head_fast_path: bool,
    pub output_records: usize, pub allocations: usize, pub capacity_bytes: usize,
}
impl HeadEpochLookupWork {
    pub fn hashes(self) -> usize { self.snapshot.hashes.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.snapshot.hashes.hashed_bytes() }
    pub fn sha256_compressions(self) -> u128 { self.snapshot.hashes.sha256_compressions() }
}

#[derive(Debug)]
pub struct HeadEpochProducer {
    context: SetChainContext, heads: HeadCapture<usize>, source: Segments<SourceRow>, postings: Segments<Postings>,
    snapshots: HeadSnapshotStore, current_snapshot: usize, stage_start: usize, stage_distinct: usize,
    work: HeadEpochProducerWork, failed: bool,
}
impl HeadEpochProducer {
    pub fn new(context: SetChainContext) -> Result<Self> {
        let mut heads = HeadCapture::new(); heads.begin(0)?;
        let mut snapshots = HeadSnapshotStore::new(context); snapshots.begin(0, 0)?; let current_snapshot = snapshots.finish()?;
        Ok(Self { context, heads, source: Segments::default(), postings: Segments::default(), snapshots,
            current_snapshot, stage_start: 0, stage_distinct: 0, work: HeadEpochProducerWork::default(), failed: false })
    }
    pub fn context(&self) -> SetChainContext { self.context }
    pub fn len(&self) -> usize { self.source.len() }
    pub fn is_empty(&self) -> bool { self.source.len() == 0 }
    pub fn leaf(&self, position: usize) -> Option<SetChainLeaf> { self.source.get(position).map(|r| r.leaf(position)) }
    pub fn work(&self) -> HeadEpochProducerWork {
        HeadEpochProducerWork { capture: self.heads.work(), snapshots: self.snapshots.work(), ..self.work }
    }
    /// Reporting scans posting containers and segment directories only here.
    pub fn memory(&self) -> HeadEpochProducerMemory {
        HeadEpochProducerMemory { source_events: self.source.len(), distinct: self.heads.len(),
            source_heap_bytes: self.source.heap_bytes(), posting_heap_bytes: self.postings.heap_bytes()
                + self.postings.iter().map(Postings::heap_bytes).sum::<usize>(),
            capture: self.heads.memory(), snapshots: self.snapshots.memory(), header_bytes: size_of::<Self>() }
    }
    pub fn current(&self) -> Result<HeadEpochFrame> {
        if self.failed { return Err(HeadEpochError::Failed); }
        Ok(HeadEpochFrame { count: self.source.len(), distinct: self.heads.len(), stage_start: self.stage_start,
            stage_distinct: self.stage_distinct, snapshot_index: self.current_snapshot,
            snapshot: self.snapshots.root(self.current_snapshot).ok_or(HeadEpochError::Invariant)? })
    }
    /// Two immutable source metadata reads for a positive original count and
    /// one snapshot span read; O(1), independent of subsequent source/stage count.
    pub fn frame(&self, count: usize) -> Result<HeadEpochFrame> {
        if count > self.source.len() { return Err(HeadEpochError::OutsideHistory); }
        if count == 0 { return Ok(HeadEpochFrame { count: 0, distinct: 0, stage_start: 0, stage_distinct: 0,
            snapshot_index: 0, snapshot: self.snapshots.root(0).ok_or(HeadEpochError::Invariant)? }); }
        let r = self.source[count - 1]; let snapshot = self.snapshots.root(r.snapshot_index).ok_or(HeadEpochError::Invariant)?;
        let start = snapshot.cut.checked_add(snapshot.distinct.max(1)).ok_or(HeadEpochError::SizeOverflow)?;
        if start == 0 || start > count { return Err(HeadEpochError::Invariant); }
        Ok(HeadEpochFrame { count, distinct: r.distinct, stage_start: start, stage_distinct: self.source[start - 1].distinct,
            snapshot_index: r.snapshot_index, snapshot })
    }
    pub fn append(&mut self, event: Event) -> Result<HeadEpochAppend> {
        if self.failed { return Err(HeadEpochError::Failed); }
        self.failed = true; let result = self.append_inner(event);
        if result.is_ok() { self.failed = false; } result
    }
    fn append_inner(&mut self, event: Event) -> Result<HeadEpochAppend> {
        let position = self.source.len(); let count = position.checked_add(1).ok_or(HeadEpochError::SizeOverflow)?;
        let mut leaf = None; let context = self.context; let source = &self.source; let work = &mut self.work;
        let (id, _) = self.heads.upsert_with(event.key, |old| {
            let previous = if let Some(p) = old {
                work.previous_source_reads += 1; let row = source.get(p)?; work.source_key_comparisons += 1;
                if row.event.key != event.key { return None; } Some(row.leaf(p).summary())
            } else { None };
            let head = SetChainLeaf::next(context, position, event, previous)?;
            work.chain.new_key_hashes += usize::from(old.is_none()); work.chain.chain_hashes += 1;
            leaf = Some(head); Some(position)
        })?;
        let leaf = leaf.ok_or(HeadEpochError::Invariant)?;
        if id == self.postings.len() {
            self.work.posting_storage += self.postings.push(Postings { first: position, tail: None }).map_err(|_| HeadEpochError::SizeOverflow)?;
        } else {
            let p = self.postings.get_mut(id).ok_or(HeadEpochError::Invariant)?;
            if p.tail.is_none() { p.tail = Some(Box::new(Segments::default())); self.work.posting_tail_allocations += 1; }
            self.work.posting_storage += p.tail.as_mut().unwrap().push(position).map_err(|_| HeadEpochError::SizeOverflow)?;
        }
        let captured = self.heads.advance_one()?; let mut finished = false;
        if let Some(row) = captured {
            if row.cut != self.stage_start || row.distinct != self.stage_distinct || row.value >= row.cut { return Err(HeadEpochError::Invariant); }
            self.work.captured_source_reads += 1;
            let head = self.source.get(row.value).ok_or(HeadEpochError::Invariant)?.leaf(row.value);
            self.work.source_key_comparisons += 1;
            if head.event.key != row.key { return Err(HeadEpochError::Invariant); }
            self.snapshots.push(head)?;
            if row.finished { self.current_snapshot = self.snapshots.finish()?; finished = true; }
        }
        let boundary = count - self.stage_start == self.stage_distinct.max(1);
        if boundary {
            if count != 1 && !finished { return Err(HeadEpochError::Invariant); }
            self.stage_start = count; self.stage_distinct = self.heads.len();
            if self.heads.begin(count)? != self.stage_distinct { return Err(HeadEpochError::Invariant); }
            self.snapshots.begin(count, self.stage_distinct)?;
        } else if finished { return Err(HeadEpochError::Invariant); }
        self.work.source_storage += self.source.push(SourceRow { event, count: leaf.count, chain: leaf.chain,
            distinct: self.heads.len(), snapshot_index: self.current_snapshot }).map_err(|_| HeadEpochError::SizeOverflow)?;
        self.work.chain.events += 1;
        let frame = HeadEpochFrame { count, distinct: self.heads.len(), stage_start: self.stage_start,
            stage_distinct: self.stage_distinct, snapshot_index: self.current_snapshot,
            snapshot: self.snapshots.root(self.current_snapshot).ok_or(HeadEpochError::Invariant)? };
        Ok(HeadEpochAppend { leaf, key_id: id, frame })
    }
    pub fn snapshot_query(&self, count: usize, key: &Hash) -> Result<(HeadSnapshotProof, HeadEpochLookupWork)> {
        let frame = self.frame(count)?;
        let (proof, snapshot) = self.snapshots.query(frame.snapshot_index, key, |p| self.leaf(p))?;
        Ok((proof, HeadEpochLookupWork { snapshot, source_reads: 2 * usize::from(count > 0) + snapshot.source_reads,
            snapshot_descriptors: 2, allocations: snapshot.allocations, capacity_bytes: snapshot.capacity_bytes, ..Default::default() }))
    }
    fn lookup_id(&self, count: usize, key: &Hash) -> Result<(Option<(usize, SetChainLeaf)>, HeadEpochLookupWork)> {
        if self.failed { return Err(HeadEpochError::Failed); }
        let frame = self.frame(count)?; let mut work = HeadEpochLookupWork {
            source_reads: 2 * usize::from(count > 0), snapshot_descriptors: 1, ..Default::default() };
        let (current, lookup) = self.heads.get(key)?; work.directory = lookup;
        let posts = if let Some((id, p)) = current {
            work.source_reads += 1; let head = self.leaf(p).ok_or(HeadEpochError::Invariant)?;
            let posts = self.postings.get(id).ok_or(HeadEpochError::Invariant)?.values(); work.posting_reads += 1;
            work.source_key_comparisons += 1;
            if head.event.key != *key || posts.len() != head.count || posts.last() != Some(&p) { return Err(HeadEpochError::Invariant); }
            if p < count { work.current_head_fast_path = true; return Ok((Some((id, head)), work)); }
            posts
        } else { Positions::empty() };
        work.snapshot_descriptors += 1;
        let (old, snapshot_work) = self.snapshots.get_head(frame.snapshot_index, key, |p| { work.source_reads += 1; self.leaf(p) })?;
        work.snapshot = snapshot_work;
        let before = old.map_or(0, |h| h.count); let width = count - frame.snapshot.cut;
        if before > posts.len() { return Err(HeadEpochError::Invariant); }
        if before > 0 { work.posting_reads += 1; if posts[before - 1] >= frame.snapshot.cut { return Err(HeadEpochError::Invariant); } }
        if before < posts.len() { work.posting_reads += 1; if posts[before] < frame.snapshot.cut { return Err(HeadEpochError::Invariant); } }
        let limit = before.checked_add(width).ok_or(HeadEpochError::SizeOverflow)?.min(posts.len());
        if limit > count { return Err(HeadEpochError::Invariant); }
        work.posting_search_width = limit - before;
        let found = posts.range(before, limit).partition_point(|&p| { work.posting_comparisons += 1; work.posting_reads += 1; p < count });
        let total = before + found;
        if total == 0 { return Ok((None, work)); }
        let id = current.ok_or(HeadEpochError::Invariant)?.0;
        work.posting_reads += 1; let position = posts[total - 1]; work.source_reads += 1;
        let head = self.leaf(position).ok_or(HeadEpochError::Invariant)?;
        work.source_key_comparisons += 1;
        if head.event.key != *key || head.count != total || position >= count
            || (total == before && Some(head) != old) { return Err(HeadEpochError::Invariant); }
        Ok((Some((id, head)), work))
    }
    /// Private producer lookup. For an old key with future occurrences, search
    /// only occurrence ordinals [c_s,min(c_s+t-s,current_count)). Comparisons are
    /// bounded by log(t-s+1), independent of later source volume. Current heads
    /// already before t are a constant additional-work fast path after lookup.
    pub fn lookup(&self, count: usize, key: &Hash) -> Result<(Option<SetChainLeaf>, HeadEpochLookupWork)> {
        let (answer, work) = self.lookup_id(count, key)?; Ok((answer.map(|(_, head)| head), work))
    }
    /// Complete global source values. Authentication is the enclosing capped
    /// query and canonical global chain, not this private posting helper.
    pub fn history(&self, count: usize, key: &Hash) -> Result<(Vec<Occurrence>, HeadEpochLookupWork)> {
        let (answer, mut work) = self.lookup_id(count, key)?; let mut values = Vec::new();
        if let Some((id, head)) = answer {
            head.count.checked_mul(size_of::<Occurrence>()).filter(|&n| n <= isize::MAX as usize).ok_or(HeadEpochError::SizeOverflow)?;
            values.try_reserve_exact(head.count).map_err(|_| HeadEpochError::Allocation)?;
            work.allocations += 1; work.capacity_bytes += values.capacity() * size_of::<Occurrence>();
            for &position in self.postings[id].values().prefix(head.count).iter() {
                work.posting_reads += 1; work.source_reads += 1;
                let leaf = self.leaf(position).ok_or(HeadEpochError::Invariant)?;
                work.source_key_comparisons += 1;
                if position >= count || leaf.event.key != *key { return Err(HeadEpochError::Invariant); }
                values.push(Occurrence { position, record: leaf.event.record }); work.output_records += 1;
            }
        }
        Ok((values, work))
    }
}
