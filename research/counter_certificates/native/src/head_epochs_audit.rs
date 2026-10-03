use super::*;

// The capture row already owns the exact key. Retain only the remaining global
// head fields; reconstruct its authenticated leaf with that immutable row key.
#[derive(Clone, Copy, Debug)]
struct AuditHead { position: usize, count: usize, chain: Hash, record: Hash }
impl AuditHead {
    fn from(leaf: SetChainLeaf) -> Self { Self { position: leaf.position, count: leaf.count, chain: leaf.chain, record: leaf.event.record } }
    fn summary(self) -> SetChainHead { SetChainHead { position: self.position, count: self.count, hash: self.chain } }
    fn leaf(self, key: Hash) -> SetChainLeaf { SetChainLeaf { position: self.position, count: self.count,
        chain: self.chain, event: Event { key, record: self.record } } }
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    #[test]
    fn unrepresentable_next_source_position_fails_before_changing_auditor_heads() {
        let mut a = HeadEpochAudit::new(SetChainContext::new([182; 32])).unwrap();
        a.frame.count = usize::MAX; // Formal native-width guard, not a real enormous source replay.
        let before = a.heads.work(); let event = Event { key: [0; 32], record: [1; 32] };
        assert_eq!(a.append(event), Err(HeadEpochError::SizeOverflow)); assert_eq!(a.heads.work(), before);
        assert_eq!(a.current(), Err(HeadEpochError::Failed)); assert_eq!(a.append(event), Err(HeadEpochError::Failed));
        assert_eq!(a.chain_work, HeadEpochHashWork::default());
        eprintln!("head epoch auditor overflow: formal_guard=1 poisoned_calls=2 head_mutations=0");
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadEpochAuditWork {
    pub chain: HeadEpochHashWork, pub capture: HeadCaptureWork, pub snapshots: HeadSnapshotBuildWork,
    pub completed_snapshots: usize,
}
impl HeadEpochAuditWork {
    pub fn hashes(self) -> usize { self.chain.hashes() + self.snapshots.hashes.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.chain.hashed_bytes() + self.snapshots.hashes.hashed_bytes() }
    pub fn sha256_compressions(self) -> u128 { self.chain.sha256_compressions() + self.snapshots.hashes.sha256_compressions() }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadEpochAuditMemory {
    pub capture: HeadCaptureMemory, pub pending: HeadSnapshotMemory, pub header_bytes: usize,
}
impl HeadEpochAuditMemory { pub fn heap_bytes(self) -> usize { self.capture.heap_bytes() + self.pending.heap_bytes() } }

#[derive(Debug)]
pub struct HeadEpochAudit {
    context: SetChainContext, heads: HeadCapture<AuditHead>, frame: HeadEpochFrame,
    builder: Option<HeadSnapshotBuilder>, completed_work: HeadSnapshotBuildWork, chain_work: HeadEpochHashWork, failed: bool,
}
impl HeadEpochAudit {
    pub fn new(context: SetChainContext) -> Result<Self> {
        let mut heads = HeadCapture::new(); heads.begin(0)?;
        let (snapshot, completed_work) = HeadSnapshotBuilder::new(context, 0, 0, HeadSnapshotMode::Root)?.finish()?;
        Ok(Self { context, heads, frame: HeadEpochFrame { count: 0, distinct: 0, stage_start: 0, stage_distinct: 0,
            snapshot_index: 0, snapshot: snapshot.root() }, builder: None, completed_work,
            chain_work: HeadEpochHashWork::default(), failed: false })
    }
    pub fn current(&self) -> Result<HeadEpochFrame> { if self.failed { Err(HeadEpochError::Failed) } else { Ok(self.frame) } }
    pub fn work(&self) -> HeadEpochAuditWork {
        let mut snapshots = self.completed_work; if let Some(b) = &self.builder { snapshots += b.work(); }
        HeadEpochAuditWork { chain: self.chain_work, capture: self.heads.work(), snapshots,
            completed_snapshots: self.frame.snapshot_index + 1 }
    }
    pub fn memory(&self) -> HeadEpochAuditMemory {
        HeadEpochAuditMemory { capture: self.heads.memory(), pending: self.builder.as_ref().map_or_else(HeadSnapshotMemory::default, HeadSnapshotBuilder::memory),
            header_bytes: size_of::<Self>() }
    }
    pub fn append(&mut self, event: Event) -> Result<HeadEpochAppend> {
        if self.failed { return Err(HeadEpochError::Failed); }
        self.failed = true; let result = self.append_inner(event);
        if result.is_ok() { self.failed = false; } result
    }
    fn append_inner(&mut self, event: Event) -> Result<HeadEpochAppend> {
        let position = self.frame.count; let count = position.checked_add(1).ok_or(HeadEpochError::SizeOverflow)?;
        let context = self.context; let work = &mut self.chain_work;
        let (id, head) = self.heads.upsert_with(event.key, |old| {
            let leaf = SetChainLeaf::next(context, position, event, old.map(AuditHead::summary))?;
            work.new_key_hashes += usize::from(old.is_none()); work.chain_hashes += 1; Some(AuditHead::from(leaf))
        })?;
        let leaf = head.leaf(event.key);
        let captured = self.heads.advance_one()?; let mut finished = false;
        if let Some(row) = captured {
            if row.cut != self.frame.stage_start || row.distinct != self.frame.stage_distinct
                || row.value.position >= row.cut { return Err(HeadEpochError::Invariant); }
            self.builder.as_mut().ok_or(HeadEpochError::Invariant)?.push(row.value.leaf(row.key))?;
            if row.finished {
                let (root, work, next) = self.builder.take().ok_or(HeadEpochError::Invariant)?
                    .finish_root_and_restart(count, self.heads.len())?;
                self.builder = Some(next); self.completed_work += work;
                self.frame.snapshot = root; self.frame.snapshot_index += 1; finished = true;
            }
        }
        let boundary = count - self.frame.stage_start == self.frame.stage_distinct.max(1);
        if boundary {
            if count != 1 && !finished { return Err(HeadEpochError::Invariant); }
            self.frame.stage_start = count; self.frame.stage_distinct = self.heads.len();
            if self.heads.begin(count)? != self.frame.stage_distinct { return Err(HeadEpochError::Invariant); }
            if count == 1 { self.builder = Some(HeadSnapshotBuilder::new(context, count, self.heads.len(), HeadSnapshotMode::Root)?); }
        } else if finished { return Err(HeadEpochError::Invariant); }
        self.frame.count = count; self.frame.distinct = self.heads.len(); self.chain_work.events += 1;
        Ok(HeadEpochAppend { leaf, key_id: id, frame: self.frame })
    }
}
