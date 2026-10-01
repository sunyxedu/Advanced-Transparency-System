use crate::{ArchiveError, ArchiveLayout, CatalogArchive, CatalogError, CatalogKey, CatalogProof, CommittedValue,
            DigestBytes, GeometryError, Interval, SourceRecord, extension_plan, ready_cover,
            record_digest, verify_catalog};
use crate::geometry::ready_parent;
use crate::object_arena::ObjectArena;
use sha2::{Digest, Sha256};

#[path = "pipeline.rs"]
pub(crate) mod pipeline;
use pipeline::{IntervalWork, SetupWork};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogContext {
    pub log_id: DigestBytes,
    pub profile_id: DigestBytes,
    pub base_height: u32,
}

impl LogContext {
    pub fn valid(self) -> bool { self.base_height < usize::BITS }
}

/// The caller must authenticate this object and its context before verification.
/// This component does not implement checkpoint signatures or semantic replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub count: usize,
    pub digest: DigestBytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChronicleBody {
    Leaf { source: DigestBytes },
    Branch { left: DigestBytes, right: DigestBytes },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChronicleOpening {
    pub catalog: DigestBytes,
    pub body: ChronicleBody,
}

pub fn chronicle_hash(interval: Interval, opening: &ChronicleOpening) -> Option<DigestBytes> {
    let mut hash = Sha256::new();
    match opening.body {
        ChronicleBody::Leaf { source } if interval.height() == 0 => {
            hash.update(b"ats-grouped/chronicle-leaf/v1\0");
            hash.update((interval.start() as u64).to_be_bytes());
            hash.update(interval.height().to_be_bytes());
            hash.update(opening.catalog);
            hash.update(source);
        }
        ChronicleBody::Branch { left, right } if interval.height() != 0 => {
            hash.update(b"ats-grouped/chronicle-branch/v1\0");
            hash.update((interval.start() as u64).to_be_bytes());
            hash.update(interval.height().to_be_bytes());
            hash.update(opening.catalog);
            hash.update(left);
            hash.update(right);
        }
        _ => return None,
    }
    Some(hash.finalize().into())
}

pub fn checkpoint_digest(context: &LogContext, count: usize, roots: &[DigestBytes]) -> Option<DigestBytes> {
    let cover = ready_cover(count, context.base_height).ok()?;
    if roots.len() != cover.len() { return None; }
    let mut hash = Sha256::new();
    hash.update(b"ats-grouped/checkpoint/v1\0");
    hash.update(context.log_id);
    hash.update(context.profile_id);
    hash.update(context.base_height.to_be_bytes());
    hash.update((count as u64).to_be_bytes());
    hash.update((roots.len() as u64).to_be_bytes());
    for root in roots { hash.update(root); }
    Some(hash.finalize().into())
}

pub fn verify_checkpoint_vector(context: &LogContext, checkpoint: &Checkpoint, roots: &[DigestBytes]) -> bool {
    checkpoint_digest(context, checkpoint.count, roots) == Some(checkpoint.digest)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChronicleError {
    Geometry(GeometryError),
    Archive(ArchiveError),
    Catalog(CatalogError),
    UnknownCheckpoint,
    UnknownInterval,
    UnreadyInterval,
}

impl From<GeometryError> for ChronicleError {
    fn from(value: GeometryError) -> Self { Self::Geometry(value) }
}
impl From<ArchiveError> for ChronicleError {
    fn from(value: ArchiveError) -> Self { Self::Archive(value) }
}
impl From<CatalogError> for ChronicleError {
    fn from(value: CatalogError) -> Self { Self::Catalog(value) }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChronicleExtension {
    pub old_roots: Vec<DigestBytes>,
    pub suffix_roots: Vec<DigestBytes>,
    pub merge_catalogs: Vec<DigestBytes>,
}

pub fn verify_extension(context: &LogContext, old: &Checkpoint, new: &Checkpoint,
                        proof: &ChronicleExtension) -> bool {
    let Ok(plan) = extension_plan(old.count, new.count, context.base_height) else { return false; };
    if proof.old_roots.len() != plan.old.len() || proof.suffix_roots.len() != plan.suffix.len()
        || proof.merge_catalogs.len() != plan.merges.len()
        || !verify_checkpoint_vector(context, old, &proof.old_roots) { return false; }
    let mut stack: Vec<(Interval, DigestBytes)> = Vec::new();
    let mut merged = 0;
    for (interval, digest) in plan.old.iter().zip(&proof.old_roots)
        .chain(plan.suffix.iter().zip(&proof.suffix_roots)) {
        stack.push((*interval, *digest));
        while stack.len() >= 2 {
            let len = stack.len();
            let (left, left_hash) = stack[len - 2];
            let (right, right_hash) = stack[len - 1];
            let Some(parent) = ready_parent(left, right, new.count, context.base_height) else { break; };
            if plan.merges.get(merged) != Some(&parent) { return false; }
            let opening = ChronicleOpening { catalog: proof.merge_catalogs[merged],
                body: ChronicleBody::Branch { left: left_hash, right: right_hash } };
            let digest = chronicle_hash(parent, &opening).expect("merged parent has positive height");
            stack.truncate(len - 2);
            stack.push((parent, digest));
            merged += 1;
        }
    }
    if merged != plan.merges.len() || stack.len() != plan.new.len()
        || !stack.iter().zip(&plan.new).all(|((actual, _), expected)| actual == expected) { return false; }
    let roots: Vec<_> = stack.into_iter().map(|(_, digest)| digest).collect();
    verify_checkpoint_vector(context, new, &roots)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChronicleStep {
    pub parent_catalog: DigestBytes,
    pub sibling: DigestBytes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntervalProof {
    pub roots: Vec<DigestBytes>,
    pub opening: ChronicleOpening,
    /// Bottom-up path; directions and interval names are determined by the target.
    pub path: Vec<ChronicleStep>,
}

pub fn verify_interval(context: &LogContext, checkpoint: &Checkpoint, target: Interval,
                       proof: &IntervalProof) -> bool {
    if !verify_checkpoint_vector(context, checkpoint, &proof.roots)
        || !target.ready(checkpoint.count, context.base_height) { return false; }
    let Ok(cover) = ready_cover(checkpoint.count, context.base_height) else { return false; };
    let Some(index) = cover.iter().position(|root| root.contains(target)) else { return false; };
    let root = cover[index];
    if proof.path.len() != (root.height() - target.height()) as usize { return false; }
    let Some(mut digest) = chronicle_hash(target, &proof.opening) else { return false; };
    let mut interval = target;
    for step in &proof.path {
        let Some(parent) = interval.parent() else { return false; };
        let (left, right) = if parent.start() == interval.start() { (digest, step.sibling) }
            else { (step.sibling, digest) };
        digest = chronicle_hash(parent, &ChronicleOpening { catalog: step.parent_catalog,
            body: ChronicleBody::Branch { left, right } }).expect("positive parent height");
        interval = parent;
    }
    interval == root && digest == proof.roots[index]
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PositionedRecord {
    pub position: usize,
    pub record: SourceRecord,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntervalHistory {
    pub opening: ChronicleOpening,
    pub catalog: CatalogProof,
    pub records: Vec<PositionedRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryProof {
    pub parts: Vec<IntervalHistory>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HistoryWork {
    pub catalogs: usize,
    pub recovered_entries: usize,
    pub routing_jumps: usize,
    pub catalog_path_steps: usize,
    pub group_node_visits: usize,
    pub output_records: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedHistoryProof {
    pub proof: HistoryProof,
    pub work: HistoryWork,
}

fn list_value(interval: Interval, key: &CatalogKey, records: &[PositionedRecord]) -> Option<Option<CommittedValue>> {
    if records.is_empty() { return Some(None); }
    if records.len() > interval.size() { return None; }
    let mut hash = Sha256::new();
    hash.update(b"values\0");
    hash.update((records.len() as u64).to_be_bytes());
    let mut previous = None;
    let mut first_digest = [0; 32];
    let mut last_digest = [0; 32];
    for entry in records {
        if entry.record.key != *key || entry.position < interval.start() || entry.position >= interval.end()
            || previous.is_some_and(|position| position >= entry.position) { return None; }
        last_digest = record_digest(entry.position, &entry.record);
        if previous.is_none() { first_digest = last_digest; }
        hash.update(last_digest);
        previous = Some(entry.position);
    }
    Some(Some(CommittedValue { count: records.len(), digest: hash.finalize().into(),
        first: records[0].position, first_digest, last: records.last()?.position, last_digest }))
}

/// Verifies a full answer relative to an authenticated catalog checkpoint.
/// Correct source-to-catalog semantics require the context's external audit profile.
/// Raw payload hashing is charged in addition to fixed-reference query work.
pub fn verify_history(context: &LogContext, checkpoint: &Checkpoint, key: &CatalogKey, proof: &HistoryProof) -> bool {
    let Ok(cover) = ready_cover(checkpoint.count, context.base_height) else { return false; };
    if proof.parts.len() != cover.len() { return false; }
    let mut roots = Vec::with_capacity(cover.len());
    for (interval, part) in cover.into_iter().zip(&proof.parts) {
        let Some(root) = chronicle_hash(interval, &part.opening) else { return false; };
        let Some(expected) = list_value(interval, key, &part.records) else { return false; };
        if !verify_catalog(&part.opening.catalog, key, expected, &part.catalog, interval.height()) { return false; }
        roots.push(root);
    }
    verify_checkpoint_vector(context, checkpoint, &roots)
}

#[derive(Clone, Copy, Debug)]
struct ChronicleNode {
    opening: ChronicleOpening,
    digest: DigestBytes,
}

/// Immutable chronological wrappers over the synchronous catalog builder.
/// Visibility follows the delayed profile, but construction is not yet scheduled.
#[derive(Clone, Debug)]
pub struct ChronicleArchive {
    context: LogContext,
    catalogs: CatalogArchive,
    nodes: Vec<ObjectArena<ChronicleNode>>,
    interval_work: IntervalWork,
    setup_work: SetupWork,
}

impl ChronicleArchive {
    pub fn new(context: LogContext) -> Result<Self, GeometryError> {
        Self::with_layout(context, ArchiveLayout::default())
    }

    pub fn with_layout(context: LogContext, layout: ArchiveLayout) -> Result<Self, GeometryError> {
        if !context.valid() { return Err(GeometryError::InvalidBaseHeight); }
        Ok(Self { context, catalogs: CatalogArchive::with_layout(layout), nodes: Vec::new(),
            interval_work: IntervalWork::default(), setup_work: SetupWork::default() })
    }

    pub fn layout(&self) -> ArchiveLayout { self.catalogs.layout() }
    pub fn len(&self) -> usize { self.catalogs.len() }
    pub fn is_empty(&self) -> bool { self.catalogs.is_empty() }
    pub fn context(&self) -> LogContext { self.context }
    pub fn catalogs(&self) -> &CatalogArchive { &self.catalogs }
    pub fn construction_work(&self) -> IntervalWork { self.interval_work }
    pub fn setup_work(&self) -> SetupWork { self.setup_work }
    pub fn retained_chronicle_nodes(&self) -> usize { self.nodes.iter().map(ObjectArena::len).sum() }
    pub fn chronicle_heap_bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<ObjectArena<ChronicleNode>>()
            + self.nodes.iter().map(ObjectArena::allocated_heap_bytes).sum::<usize>()
    }

    fn node(&self, interval: Interval) -> Result<&ChronicleNode, ChronicleError> {
        self.nodes.get(interval.height() as usize).and_then(|level| level.get(interval.index()))
            .ok_or(ChronicleError::UnknownInterval)
    }

    fn checked_cover(&self, count: usize) -> Result<Vec<Interval>, ChronicleError> {
        if count > self.len() { return Err(ChronicleError::UnknownCheckpoint); }
        Ok(ready_cover(count, self.context.base_height)?)
    }

    pub fn append(&mut self, record: SourceRecord) -> Result<(), ChronicleError> {
        pipeline::append_eager(self, record)
    }

    #[cfg(test)]
    fn append_reference(&mut self, record: SourceRecord) -> Result<(), ChronicleError> {
        self.catalogs.append(record)?;
        let count = self.len();
        for height in 0..=count.trailing_zeros() {
            let index = (count >> height) - 1;
            let interval = Interval::new(index << height, height)?;
            let catalog = self.catalogs.catalog(height, index).expect("completed catalog").root();
            let body = if height == 0 {
                ChronicleBody::Leaf { source: self.catalogs.values().reference(count - 1).expect("new source reference") }
            } else {
                let [left, right] = interval.children().expect("positive height");
                ChronicleBody::Branch { left: self.node(left)?.digest, right: self.node(right)?.digest }
            };
            let opening = ChronicleOpening { catalog, body };
            let digest = chronicle_hash(interval, &opening).expect("matching node kind");
            self.nodes.resize_with(self.nodes.len().max(height as usize + 1), ObjectArena::default);
            assert_eq!(self.nodes[height as usize].len(), index);
            self.nodes[height as usize].push(ChronicleNode { opening, digest });
        }
        Ok(())
    }

    pub fn root_vector(&self, count: usize) -> Result<Vec<DigestBytes>, ChronicleError> {
        self.checked_cover(count)?.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect()
    }

    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ChronicleError> {
        let roots = self.root_vector(count)?;
        Ok(Checkpoint { count, digest: checkpoint_digest(&self.context, count, &roots).expect("exact root vector") })
    }

    pub fn prove_extension(&self, old_count: usize, new_count: usize) -> Result<ChronicleExtension, ChronicleError> {
        if new_count > self.len() { return Err(ChronicleError::UnknownCheckpoint); }
        let plan = extension_plan(old_count, new_count, self.context.base_height)?;
        Ok(ChronicleExtension {
            old_roots: plan.old.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect::<Result<_, ChronicleError>>()?,
            suffix_roots: plan.suffix.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect::<Result<_, ChronicleError>>()?,
            merge_catalogs: plan.merges.into_iter().map(|interval| Ok(self.node(interval)?.opening.catalog)).collect::<Result<_, ChronicleError>>()?,
        })
    }

    pub fn prove_interval(&self, count: usize, target: Interval) -> Result<IntervalProof, ChronicleError> {
        let cover = self.checked_cover(count)?;
        if !target.ready(count, self.context.base_height) { return Err(ChronicleError::UnreadyInterval); }
        let root = cover.iter().copied().find(|root| root.contains(target)).ok_or(ChronicleError::UnknownInterval)?;
        let roots = cover.into_iter().map(|interval| Ok(self.node(interval)?.digest)).collect::<Result<_, ChronicleError>>()?;
        let mut proof = IntervalProof { roots, opening: self.node(target)?.opening, path: Vec::new() };
        let mut interval = target;
        while interval != root {
            let parent = interval.parent().expect("containing root exists");
            let [left, right] = parent.children().expect("parent has children");
            let sibling = if interval == left { right } else { left };
            proof.path.push(ChronicleStep { parent_catalog: self.node(parent)?.opening.catalog,
                sibling: self.node(sibling)?.digest });
            interval = parent;
        }
        Ok(proof)
    }

    pub fn prove_history(&self, count: usize, key: &CatalogKey) -> Result<GeneratedHistoryProof, ChronicleError> {
        let cover = self.checked_cover(count)?;
        let mut result = GeneratedHistoryProof { proof: HistoryProof { parts: Vec::with_capacity(cover.len()) },
            work: HistoryWork::default() };
        for interval in cover {
            let lookup = self.catalogs.prove(interval.height(), interval.index(), key)?;
            result.work.catalogs += 1;
            result.work.recovered_entries += lookup.generated.work.recovered_entries;
            result.work.routing_jumps += lookup.routing_jumps;
            result.work.catalog_path_steps += lookup.generated.proof.path.len();
            let records = if let Some(group) = lookup.group {
                let mut members = self.catalogs.values().groups().members(group).expect("opened group");
                let records: Vec<_> = members.by_ref().map(|position| PositionedRecord {
                    position, record: self.catalogs.values().record(position).expect("source group member").clone(),
                }).collect();
                result.work.group_node_visits += members.visits();
                records
            } else { Vec::new() };
            result.work.output_records += records.len();
            result.proof.parts.push(IntervalHistory { opening: self.node(interval)?.opening,
                catalog: lookup.generated.proof, records });
        }
        Ok(result)
    }
}
