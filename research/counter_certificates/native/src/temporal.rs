//! Original-checkpoint temporal index over canonical digest Events. Checkpoints
//! require independent semantic certification; this layer does not authenticate
//! raw records, mapper semantics or signer policy by itself.
use std::mem::size_of;
use sha2::{Digest,Sha256};
use ats_grouped_catalog_research::{SourceArchive,SourceCheckpoint,verify_source_inclusion,verify_source_consistency};
use crate::{Checkpoint,Event,Hash,HistoryValue,Occurrence,TemporalRef,TemporalKind,
    temporal_births,temporal_birth_count,temporal_cover,SharedSeedTable,SharedSeedEntry,
    SharedSeedRecipe,SharedSeedDescriptor,SharedSeedEvaluationProof,SharedSeedDraw,
    SharedSeedCoefficient,SharedSeedLimits,SharedSeedError,SharedSeedWork,SharedSeedHashWork,
    replay_shared_seed,verify_shared_seed_evaluation,verify_shared_seed_collision};
use crate::shared_seed_bits::{Tree,hash,verify_path};
use crate::directory::Directory;
use crate::segments::Segments;

const MANIFEST: u8 = 5;
const CHAIN: u8 = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemporalContext { pub log_id: Hash, pub arity_log: u8, pub failure_bits: u16 }
impl TemporalContext {
    pub fn binding(self) -> Option<Hash> {
        crate::temporal_geometry::radix(self.arity_log)?;
        if self.failure_bits == 0 { return None; }
        let mut h = Sha256::new(); h.update(b"ats-temporal/profile/v1\0"); h.update(self.log_id);
        h.update([self.arity_log]); h.update(self.failure_bits.to_be_bytes()); Some(h.finalize().into())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemporalError { Profile, Range, Size, Failed, Source, Recipe, Invariant, Table(SharedSeedError) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemporalRecord { pub event: Event, pub count: usize, pub chain: Hash }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TemporalSourceProof { pub position: usize, pub record: TemporalRecord, pub manifest: Hash, pub siblings: Vec<Hash> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TemporalTableProof { pub birth: TemporalSourceProof, pub descriptor: SharedSeedDescriptor, pub siblings: Vec<Hash> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TemporalExclusion {
    Leaf(TemporalSourceProof), Small(TemporalTableProof),
    Large { table: TemporalTableProof, evaluation: SharedSeedEvaluationProof, owner: Option<TemporalSourceProof> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TemporalLatestProof { pub head: Option<TemporalSourceProof>, pub exclusions: Vec<TemporalExclusion> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TemporalHistoryProof { pub latest: TemporalLatestProof, pub occurrences: Vec<Occurrence> }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TemporalWork {
    pub events: usize,
    pub table_attempts: usize,
    pub tables: usize,
    pub source_row_visits: u128,
    pub coefficient_requests: u128,
    pub coefficient_draws: u128,
    pub primary_key_evaluations: u128,
    pub secondary_key_evaluations: u128,
    pub cleared_secondary_slots: u128,
    pub authenticated_hashes: SharedSeedHashWork,
    pub source_parent_hashes: usize,
    pub source_fold_hashes: usize,
    pub source_leaf_hash_bytes: u128,
}
impl TemporalWork {
    pub fn hashes(self) -> usize { self.authenticated_hashes.hashes+self.events+self.source_parent_hashes+self.source_fold_hashes }
    fn include(&mut self, w: SharedSeedWork) {
        self.coefficient_requests += w.coefficient_requests as u128;
        self.coefficient_draws += w.coefficient_draws as u128;
        self.primary_key_evaluations += w.primary_key_evaluations as u128;
        self.secondary_key_evaluations += w.secondary_key_evaluations as u128;
        self.cleared_secondary_slots += w.cleared_secondary_slots as u128;
        self.hash_work(w.hashes);
    }
    fn hash_work(&mut self, w: SharedSeedHashWork) {
        self.authenticated_hashes.hashes += w.hashes;
        self.authenticated_hashes.bytes += w.bytes;
        self.authenticated_hashes.compressions += w.compressions;
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TemporalQueryWork {
    pub directory_branches: usize, pub posting_probes: usize, pub pieces: usize,
    pub source_node_reads: usize, pub source_fold_hashes: usize, pub inverse_forward_calls: usize,
    pub history_records: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TemporalMemory {
    pub events: usize, pub manifests: usize, pub tables: usize, pub source: usize,
    pub checkpoints: usize, pub directory: usize, pub heads: usize, pub stamps: usize,
}
impl TemporalMemory {
    pub fn heap_bytes(self) -> usize { self.events+self.manifests+self.tables+self.source+self.checkpoints+self.directory+self.heads+self.stamps }
}

fn chain_empty(context: Hash, key: Hash, w: &mut SharedSeedHashWork) -> Hash { hash(context,CHAIN,0,&[],&key,w) }
fn chain_next(context: Hash, previous: Hash, event: Event, count: usize, position: usize, w: &mut SharedSeedHashWork) -> Hash {
    let mut bytes = [0;96]; bytes[..32].copy_from_slice(&previous);
    bytes[32..64].copy_from_slice(&event.key); bytes[64..].copy_from_slice(&event.record);
    hash(context,CHAIN,1,&[count,position],&bytes,w)
}
fn source_bytes(context: Hash, position: usize, record: TemporalRecord, manifest: Hash) -> Vec<u8> {
    let mut bytes = b"ats-temporal/source-event/v1\0".to_vec(); bytes.extend(context);
    bytes.extend((position as u64).to_be_bytes()); bytes.extend(record.event.key); bytes.extend(record.event.record);
    bytes.extend((record.count as u64).to_be_bytes()); bytes.extend(record.chain); bytes.extend(manifest); bytes
}
fn descriptor_bytes(descriptor: &SharedSeedDescriptor) -> Vec<u8> {
    let mut bytes = Vec::new();
    match descriptor {
        SharedSeedDescriptor::Small(keys) => {
            bytes.push(0); bytes.extend((keys.len() as u64).to_be_bytes());
            for key in keys { bytes.extend(key); }
        }
        SharedSeedDescriptor::Large(root) => {
            bytes.push(1); bytes.extend((root.distinct as u64).to_be_bytes());
            for a in root.primary { bytes.extend(a.to_le_bytes()); }
            bytes.extend((root.pool_count as u64).to_be_bytes()); bytes.extend(root.pool_root);
            for field in [root.capacity,root.selector,root.occupied] {
                bytes.extend((field.bit_len as u64).to_be_bytes()); bytes.extend((field.ones as u64).to_be_bytes()); bytes.extend(field.hash);
            }
        }
    }
    bytes
}
fn manifest_leaf(context: Hash, end: usize, count: usize, index: usize, reference: TemporalRef,
                 descriptor: &SharedSeedDescriptor, w: &mut SharedSeedHashWork) -> Hash {
    let (tag,part) = match reference.kind { TemporalKind::Leaf => (0,0),TemporalKind::Prefix(i) => (1,i),TemporalKind::Suffix(i) => (2,i) };
    hash(context,MANIFEST,0,&[end,count,index,reference.height as usize,reference.start,tag,part as usize],&descriptor_bytes(descriptor),w)
}
fn source_cp(cp: Checkpoint) -> SourceCheckpoint { SourceCheckpoint { count:cp.count,root:cp.root } }
fn valid_checkpoint(cp: Checkpoint) -> bool { cp.count != 0 || cp.root == Hash::from(Sha256::digest([])) }
fn checked_source(bound: Hash, cp: Checkpoint, proof: &TemporalSourceProof) -> bool {
    proof.position < cp.count && proof.record.count > 0 && proof.record.count <= proof.position+1
        && verify_source_inclusion(&source_cp(cp),proof.position,
            &crate::source_leaf_digest(&source_bytes(bound,proof.position,proof.record,proof.manifest)),&proof.siblings)
}

pub fn verify_temporal_source(context: TemporalContext, cp: Checkpoint, proof: &TemporalSourceProof) -> bool {
    context.binding().is_some_and(|bound| valid_checkpoint(cp) && checked_source(bound,cp,proof))
}

fn checked_table(context: TemporalContext, bound: Hash, cp: Checkpoint, reference: TemporalRef, proof: &TemporalTableProof) -> bool {
    let Some((begin,end)) = reference.bounds(context.arity_log) else { return false; };
    let Some((born,offset)) = reference.manifest_slot(context.arity_log) else { return false; };
    if proof.birth.position != born || !checked_source(bound,cp,&proof.birth) { return false; }
    let distinct = match &proof.descriptor {
        SharedSeedDescriptor::Small(keys) => {
            if keys.is_empty() || keys.len() > 4 || keys.windows(2).any(|p| p[0] >= p[1]) { return false; } keys.len()
        }
        SharedSeedDescriptor::Large(root) => root.distinct,
    };
    if distinct == 0 || distinct > end-begin { return false; }
    let count = temporal_birth_count(context.arity_log,end).unwrap(); let mut work = SharedSeedHashWork::default();
    let leaf = manifest_leaf(bound,end,count,offset,reference,&proof.descriptor,&mut work);
    verify_path(bound,MANIFEST,count,offset,leaf,proof.birth.manifest,&proof.siblings,&mut work)
}

fn checked_exclusion(context: TemporalContext, bound: Hash, cp: Checkpoint, key: Hash,
                     reference: TemporalRef, proof: &TemporalExclusion) -> bool {
    let Some((begin,end)) = reference.bounds(context.arity_log) else { return false; };
    if end > cp.count { return false; }
    match proof {
        TemporalExclusion::Leaf(p) => reference.height == 0 && p.position == begin
            && checked_source(bound,cp,p) && p.record.event.key != key,
        TemporalExclusion::Small(p) => {
            let SharedSeedDescriptor::Small(keys) = &p.descriptor else { return false; };
            reference.height > 0 && !keys.contains(&key) && checked_table(context,bound,cp,reference,p)
        }
        TemporalExclusion::Large { table,evaluation,owner } => {
            let SharedSeedDescriptor::Large(root) = table.descriptor else { return false; };
            if !checked_table(context,bound,cp,reference,table) { return false; }
            let Some(owner) = owner else {
                return verify_shared_seed_evaluation(bound,root,key,evaluation).is_some_and(|((_,occupied),_)| !occupied);
            };
            begin <= owner.position && owner.position < end && checked_source(bound,cp,owner)
                && verify_shared_seed_collision(bound,root,key,owner.record.event.key,evaluation)
        }
    }
}

pub fn verify_temporal_latest(context: TemporalContext, cp: Checkpoint, key: Hash, proof: &TemporalLatestProof) -> Option<Option<HistoryValue>> {
    let bound = context.binding()?;
    if !valid_checkpoint(cp) { return None; }
    let (start,head) = if let Some(p) = &proof.head {
        if !checked_source(bound,cp,p) || p.record.event.key != key { return None; }
        (p.position.checked_add(1)?,Some(HistoryValue { count:p.record.count,head:p.record.chain,
            last:Occurrence { position:p.position,record:p.record.event.record } }))
    } else { (0,None) };
    let references = temporal_cover(context.arity_log,start,cp.count)?;
    if references.len() != proof.exclusions.len() { return None; }
    for (&reference,piece) in references.iter().zip(&proof.exclusions) {
        if !checked_exclusion(context,bound,cp,key,reference,piece) { return None; }
    }
    Some(head)
}

pub fn verify_temporal_history(context: TemporalContext, cp: Checkpoint, key: Hash, proof: &TemporalHistoryProof) -> bool {
    let Some(head) = verify_temporal_latest(context,cp,key,&proof.latest) else { return false; };
    let Some(head) = head else { return proof.occurrences.is_empty(); };
    if proof.occurrences.len() != head.count { return false; }
    let bound = context.binding().unwrap(); let mut work = SharedSeedHashWork::default();
    let mut chain = chain_empty(bound,key,&mut work); let mut previous = None;
    for (i,&occurrence) in proof.occurrences.iter().enumerate() {
        if occurrence.position >= cp.count || previous.is_some_and(|p| p >= occurrence.position) { return false; }
        chain = chain_next(bound,chain,Event { key,record:occurrence.record },i+1,occurrence.position,&mut work);
        previous = Some(occurrence.position);
    }
    proof.occurrences.last() == Some(&head.last) && chain == head.head
}

pub fn verify_temporal_extension(context: TemporalContext, old: Checkpoint, new: Checkpoint, proof: &[Hash]) -> bool {
    context.binding().is_some() && valid_checkpoint(old) && valid_checkpoint(new)
        && verify_source_consistency(&source_cp(old),&source_cp(new),proof)
}

#[derive(Clone, Copy)]
struct Stored { record: TemporalRecord, key_id: usize }
struct Manifest { tables: Vec<SharedSeedTable>, tree: Tree }

pub struct TemporalArchive {
    context: TemporalContext, bound: Hash,
    events: Segments<Stored>, manifests: Segments<Manifest>, source: SourceArchive, roots: Segments<Hash>,
    directory: Directory, heads: Vec<(usize,Hash)>, stamps: Vec<usize>, work: TemporalWork, failed: bool,
}

impl TemporalArchive {
    pub fn new(context: TemporalContext) -> Result<Self,TemporalError> {
        let bound = context.binding().ok_or(TemporalError::Profile)?;
        Ok(Self { context,bound,events:Segments::default(),manifests:Segments::default(),source:SourceArchive::new(),
            roots:Segments::default(),directory:Directory::default(),heads:Vec::new(),stamps:Vec::new(),
            work:TemporalWork::default(),failed:false })
    }
    pub fn len(&self) -> usize { self.roots.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn failed(&self) -> bool { self.failed }
    pub fn work(&self) -> TemporalWork { self.work }
    pub fn directory_work(&self) -> crate::DirectoryWork { self.directory.traversal_work() }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint,TemporalError> {
        if count == 0 { return Ok(Checkpoint { count,root:Sha256::digest([]).into() }); }
        self.roots.get(count-1).copied().map(|root| Checkpoint { count,root }).ok_or(TemporalError::Range)
    }
    pub fn current(&self) -> Result<Checkpoint,TemporalError> {
        if self.failed { Err(TemporalError::Failed) } else { self.checkpoint(self.len()) }
    }
    /// The caller fixes the Event before the first fresh coefficient request.
    /// Any error or unwind leaves publication poisoned; old checkpoints remain.
    pub fn append(&mut self, event: Event,
                  mut sampler: impl FnMut(TemporalRef,SharedSeedDraw) -> Option<SharedSeedCoefficient>)
                  -> Result<(Checkpoint,Vec<SharedSeedRecipe>),TemporalError> {
        if self.failed { return Err(TemporalError::Failed); }
        self.failed = true;
        let end = self.len().checked_add(1).ok_or(TemporalError::Size)?; let position = end-1;
        if self.events.len() != position || self.source.len() != position { return Err(TemporalError::Invariant); }
        let id = self.directory.append(event.key,position).map_err(|_| TemporalError::Size)?;
        if id == self.heads.len() {
            self.heads.push((0,chain_empty(self.bound,event.key,&mut self.work.authenticated_hashes)));
            self.stamps.push(0);
        }
        let previous = self.heads[id]; let count = previous.0.checked_add(1).ok_or(TemporalError::Size)?;
        let chain = chain_next(self.bound,previous.1,event,count,position,&mut self.work.authenticated_hashes);
        self.heads[id] = (count,chain);
        let record = TemporalRecord { event,count,chain };
        self.events.push(Stored { record,key_id:id }).map_err(|_| TemporalError::Size)?;
        let references = temporal_births(self.context.arity_log,end).ok_or(TemporalError::Range)?;
        let mut tables = Vec::with_capacity(references.len()); let mut recipes = Vec::with_capacity(references.len());
        let mut leaves = Vec::with_capacity(references.len());
        for (offset,&reference) in references.iter().enumerate() {
            let (begin,finish) = reference.bounds(self.context.arity_log).ok_or(TemporalError::Range)?;
            if finish != end { return Err(TemporalError::Invariant); }
            let ordinal = self.work.table_attempts.checked_add(1).ok_or(TemporalError::Size)?;
            self.work.table_attempts = ordinal;
            let mut entries = Vec::new();
            for p in begin..end {
                self.work.source_row_visits += 1;
                let stored = self.events[p];
                if self.stamps[stored.key_id] != ordinal {
                    self.stamps[stored.key_id] = ordinal;
                    entries.push(SharedSeedEntry { key:stored.record.event.key,position:p-begin });
                }
            }
            let limits = SharedSeedLimits::lifetime(ordinal,self.context.failure_bits as usize).ok_or(TemporalError::Size)?;
            let (table,work) = match SharedSeedTable::build(self.bound,end-begin,&entries,limits,|draw| sampler(reference,draw)) {
                Ok(result) => result,
                Err(failure) => { self.work.include(failure.work); return Err(TemporalError::Table(failure.error)); }
            };
            self.work.include(work); self.work.tables += 1;
            leaves.push(manifest_leaf(self.bound,end,references.len(),offset,reference,&table.descriptor(),&mut self.work.authenticated_hashes));
            recipes.push(table.recipe()); tables.push(table);
        }
        let tree = Tree::new(self.bound,MANIFEST,leaves,&mut self.work.authenticated_hashes).ok_or(TemporalError::Size)?;
        let manifest_root = tree.root();
        self.manifests.push(Manifest { tables,tree }).map_err(|_| TemporalError::Size)?;
        let (cp,work) = self.source.append(&source_bytes(self.bound,position,record,manifest_root)).map_err(|_| TemporalError::Source)?;
        self.work.source_parent_hashes += work.parent_hashes; self.work.source_fold_hashes += work.root_fold_hashes;
        self.work.source_leaf_hash_bytes += work.leaf_hash_bytes as u128;
        self.roots.push(cp.root).map_err(|_| TemporalError::Size)?;
        self.work.events += 1; self.failed = false;
        Ok((Checkpoint { count:cp.count,root:cp.root },recipes))
    }
    fn opening(&self, count: usize, position: usize, work: &mut TemporalQueryWork) -> Result<TemporalSourceProof,TemporalError> {
        self.checkpoint(count)?;
        let path = self.source.prove_inclusion(count,position).map_err(|_| TemporalError::Source)?;
        work.source_node_reads += path.work.node_reads; work.source_fold_hashes += path.work.fold_hashes;
        Ok(TemporalSourceProof { position,record:self.events.get(position).ok_or(TemporalError::Range)?.record,
            manifest:self.manifests.get(position).ok_or(TemporalError::Range)?.tree.root(),siblings:path.hashes })
    }
    pub fn source_proof(&self, count: usize, position: usize) -> Result<TemporalSourceProof,TemporalError> {
        self.opening(count,position,&mut TemporalQueryWork::default())
    }
    pub fn recipes(&self, end: usize) -> Result<Vec<SharedSeedRecipe>,TemporalError> {
        self.checkpoint(end)?;
        if end == 0 { return Err(TemporalError::Range); }
        Ok(self.manifests.get(end-1).ok_or(TemporalError::Range)?.tables.iter().map(SharedSeedTable::recipe).collect())
    }
    fn exclude(&self, count: usize, key: Hash, reference: TemporalRef, work: &mut TemporalQueryWork) -> Result<TemporalExclusion,TemporalError> {
        let (begin,end) = reference.bounds(self.context.arity_log).ok_or(TemporalError::Range)?;
        if end > count { return Err(TemporalError::Range); }
        if reference.height == 0 {
            let opening = self.opening(count,begin,work)?;
            if opening.record.event.key == key { return Err(TemporalError::Invariant); }
            return Ok(TemporalExclusion::Leaf(opening));
        }
        let (born,offset) = reference.manifest_slot(self.context.arity_log).ok_or(TemporalError::Range)?;
        let manifest = self.manifests.get(born).ok_or(TemporalError::Range)?;
        let table = manifest.tables.get(offset).ok_or(TemporalError::Range)?;
        let descriptor = table.descriptor();
        let proof = TemporalTableProof { birth:self.opening(count,born,work)?,descriptor,
            siblings:manifest.tree.open(offset).ok_or(TemporalError::Invariant)? };
        if let SharedSeedDescriptor::Small(keys) = &proof.descriptor {
            if keys.contains(&key) { return Err(TemporalError::Invariant); }
            return Ok(TemporalExclusion::Small(proof));
        }
        let (slot,occupied) = table.evaluate(key).ok_or(TemporalError::Invariant)?;
        let owner = if occupied {
            let (local,calls) = table.owner(slot.ok_or(TemporalError::Invariant)?,|p| {
                if p >= end-begin { return None; } self.events.get(begin+p).map(|e| e.record.event.key)
            }).ok_or(TemporalError::Invariant)?;
            work.inverse_forward_calls += calls.forward_evaluations;
            let owner = self.opening(count,begin+local,work)?;
            if owner.record.event.key == key { return Err(TemporalError::Invariant); } Some(owner)
        } else { None };
        Ok(TemporalExclusion::Large { table:proof,evaluation:table.prove_evaluation(key).ok_or(TemporalError::Invariant)?,owner })
    }
    pub fn latest(&self, count: usize, key: Hash) -> Result<(TemporalLatestProof,TemporalQueryWork),TemporalError> {
        self.checkpoint(count)?; let mut work = TemporalQueryWork::default();
        let (positions,branches) = self.directory.get(&key); work.directory_branches += branches;
        // No original query binary-searches an unbounded future posting tail.
        let positions = positions.prefix(count);
        let cut = positions.partition_point(|&p| { work.posting_probes += 1; p < count });
        let head = match positions.prefix(cut).last() { Some(&p) => Some(self.opening(count,p,&mut work)?),None => None };
        let start = head.as_ref().map_or(0,|p| p.position+1);
        let references = temporal_cover(self.context.arity_log,start,count).ok_or(TemporalError::Range)?;
        let mut exclusions = Vec::with_capacity(references.len());
        for reference in references { work.pieces += 1; exclusions.push(self.exclude(count,key,reference,&mut work)?); }
        Ok((TemporalLatestProof { head,exclusions },work))
    }
    pub fn history(&self, count: usize, key: Hash) -> Result<(TemporalHistoryProof,TemporalQueryWork),TemporalError> {
        let (latest,mut work) = self.latest(count,key)?;
        let wanted = latest.head.as_ref().map_or(0,|h| h.record.count);
        let (positions,branches) = self.directory.get(&key); work.directory_branches += branches;
        let positions = positions.prefix(wanted); work.history_records += positions.len();
        let occurrences = positions.iter().map(|&position| Occurrence { position,record:self.events[position].record.event.record }).collect();
        Ok((TemporalHistoryProof { latest,occurrences },work))
    }
    pub fn extension(&self, old: usize, new: usize) -> Result<Vec<Hash>,TemporalError> {
        self.checkpoint(old)?; self.checkpoint(new)?;
        Ok(self.source.prove_consistency(old,new).map_err(|_| TemporalError::Range)?.hashes)
    }
    pub fn memory(&self) -> TemporalMemory {
        TemporalMemory { events:self.events.heap_bytes(),manifests:self.manifests.heap_bytes()+self.manifests.iter().map(|m| m.tree.heap()).sum::<usize>(),
            tables:self.manifests.iter().map(|m| m.tables.capacity()*size_of::<SharedSeedTable>()+m.tables.iter().map(|t| t.memory().heap_bytes).sum::<usize>()).sum(),
            source:self.source.heap_bytes(),checkpoints:self.roots.heap_bytes(),directory:self.directory.heap_bytes(),
            heads:self.heads.capacity()*size_of::<(usize,Hash)>(),stamps:self.stamps.capacity()*size_of::<usize>() }
    }
}

struct Frontier { count: usize, root: Hash, peaks: Vec<Option<Hash>> }
impl Frontier {
    fn new() -> Self { Self { count:0,root:Sha256::digest([]).into(),peaks:Vec::new() } }
    fn append(&mut self, input: &[u8]) -> Result<Checkpoint,TemporalError> {
        let count = self.count.checked_add(1).ok_or(TemporalError::Size)?;
        let parent = |l: Hash,r: Hash| { let mut h = Sha256::new(); h.update([1]); h.update(l); h.update(r); Hash::from(h.finalize()) };
        let mut node = crate::source_leaf_digest(input); let mut level = 0;
        while let Some(left) = self.peaks.get_mut(level).and_then(Option::take) { node = parent(left,node); level += 1; }
        if self.peaks.len() == level { self.peaks.push(None); }
        if self.peaks[level].is_some() { return Err(TemporalError::Invariant); }
        self.peaks[level] = Some(node);
        let mut root = None;
        for peak in self.peaks.iter().flatten() { root = Some(match root { None => *peak,Some(right) => parent(*peak,right) }); }
        self.count = count; self.root = root.ok_or(TemporalError::Invariant)?;
        Ok(Checkpoint { count,root:self.root })
    }
}

/// Independent source-only index replay. Retains all own key/ID history for
/// future interval builds, plus current chain heads and a logarithmic frontier.
pub struct TemporalAudit {
    context: TemporalContext, bound: Hash, keys: Vec<(Hash,usize)>, directory: Directory,
    heads: Vec<(usize,Hash)>, stamps: Vec<usize>, source: Frontier, tables: usize, rows: u128, failed: bool,
}
impl TemporalAudit {
    pub fn new(context: TemporalContext) -> Result<Self,TemporalError> {
        Ok(Self { context,bound:context.binding().ok_or(TemporalError::Profile)?,keys:Vec::new(),directory:Directory::default(),
            heads:Vec::new(),stamps:Vec::new(),source:Frontier::new(),tables:0,rows:0,failed:false })
    }
    pub fn current(&self) -> Result<Checkpoint,TemporalError> {
        if self.failed { return Err(TemporalError::Failed); }
        Ok(Checkpoint { count:self.source.count,root:self.source.root })
    }
    pub fn accepted_tables(&self) -> usize { self.tables }
    pub fn source_row_visits(&self) -> u128 { self.rows }
    pub fn heap_bytes(&self) -> usize {
        self.keys.capacity()*size_of::<(Hash,usize)>()+self.directory.heap_bytes()+self.heads.capacity()*size_of::<(usize,Hash)>()
            +self.stamps.capacity()*size_of::<usize>()+self.source.peaks.capacity()*size_of::<Option<Hash>>()
    }
    pub fn append(&mut self, own_event: Event, recipes: &[SharedSeedRecipe], claimed: Checkpoint) -> Result<Checkpoint,TemporalError> {
        if self.failed { return Err(TemporalError::Failed); } self.failed = true;
        let end = self.source.count.checked_add(1).ok_or(TemporalError::Size)?;
        if claimed.count != end { return Err(TemporalError::Source); }
        let r = 1usize << self.context.arity_log;
        let mut quotient = end; let mut complete = 0;
        while quotient%r == 0 { complete += 1; quotient /= r; }
        let number = complete*r+1;
        if recipes.len() != number { return Err(TemporalError::Recipe); }
        let position = end-1; let id = self.directory.append(own_event.key,position).map_err(|_| TemporalError::Size)?;
        let mut hash_work = SharedSeedHashWork::default();
        if id == self.heads.len() { self.heads.push((0,chain_empty(self.bound,own_event.key,&mut hash_work))); self.stamps.push(0); }
        let (previous_count,previous_chain) = self.heads[id]; let count = previous_count+1;
        let chain = chain_next(self.bound,previous_chain,own_event,count,position,&mut hash_work);
        self.heads[id] = (count,chain); self.keys.push((own_event.key,id));
        let mut leaves = Vec::with_capacity(number);
        for (offset,recipe) in recipes.iter().enumerate() {
            let height = offset/r+1; let within = offset%r;
            let child = 1u128 << (self.context.arity_log as usize*(height-1));
            let width = child*r as u128; let start = (position as u128/width)*width;
            let (kind,begin) = if within == 0 { (TemporalKind::Prefix(((end as u128-start)/child) as u16),start) }
                else { (TemporalKind::Suffix(within as u16),start+within as u128*child) };
            let begin = usize::try_from(begin).map_err(|_| TemporalError::Size)?;
            let ordinal = self.tables.checked_add(1).ok_or(TemporalError::Size)?;
            let mut entries = Vec::new();
            for p in begin..end {
                self.rows += 1; let (key,index) = self.keys[p];
                if self.stamps[index] != ordinal { self.stamps[index] = ordinal; entries.push(SharedSeedEntry { key,position:p-begin }); }
            }
            let (descriptor,_) = replay_shared_seed(self.bound,end-begin,&entries,recipe).map_err(TemporalError::Table)?;
            let reference = TemporalRef { height:height as u32,start:start as usize,kind };
            leaves.push(manifest_leaf(self.bound,end,number,offset,reference,&descriptor,&mut hash_work));
            self.tables += 1;
        }
        let tree = Tree::new(self.bound,MANIFEST,leaves,&mut hash_work).ok_or(TemporalError::Size)?;
        let computed = self.source.append(&source_bytes(self.bound,position,TemporalRecord { event:own_event,count,chain },tree.root()))?;
        if computed != claimed { return Err(TemporalError::Source); }
        self.failed = false; Ok(computed)
    }
}

#[cfg(test)]
#[path = "temporal_tests.rs"]
mod tests;
