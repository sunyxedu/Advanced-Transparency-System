//! Strong comparison primitive: persistent compressed radix map plus per-key
//! hash chains. Established ingredients, not a proposed novelty. Original roots
//! are retained. Full raw semantic auditing is required, and this primitive by
//! itself supplies no chronological extension proof or source authentication.
use sha2::{Digest, Sha256};
use crate::{ArchiveError, Checkpoint, Event, Hash, Occurrence, SegmentWork};
use crate::segments::Segments;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryValue { pub count: usize, pub head: Hash, pub last: Occurrence }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapStep { pub bit: u16, pub sibling: Hash }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapProof { pub terminal: Option<(Hash, HistoryValue)>, pub path: Vec<MapStep> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MapHistoryProof { pub map: MapProof, pub occurrences: Vec<Occurrence> }

fn empty_map(context: &Hash) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-baseline/map-empty/v1\0"); h.update(context); h.finalize().into()
}
fn empty_chain(context: &Hash, key: &Hash) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-baseline/chain-empty/v1\0"); h.update(context); h.update(key); h.finalize().into()
}
fn chain_step(context: &Hash, key: &Hash, previous: Hash, count: usize, occurrence: Occurrence) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-baseline/chain-step/v1\0"); h.update(context); h.update(key);
    h.update(previous); h.update((count as u64).to_be_bytes()); h.update((occurrence.position as u64).to_be_bytes());
    h.update(occurrence.record); h.finalize().into()
}
fn leaf_hash(context: &Hash, key: &Hash, value: HistoryValue) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-baseline/map-leaf/v1\0"); h.update(context); h.update(key);
    h.update((value.count as u64).to_be_bytes()); h.update(value.head);
    h.update((value.last.position as u64).to_be_bytes()); h.update(value.last.record); h.finalize().into()
}
fn branch_hash(context: &Hash, bit: u16, children: [Hash; 2]) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-baseline/map-branch/v1\0"); h.update(context); h.update(bit.to_be_bytes());
    h.update(children[0]); h.update(children[1]); h.finalize().into()
}
fn wrapped(context: &Hash, count: usize, root: Hash) -> Checkpoint {
    let mut h = Sha256::new(); h.update(b"ats-baseline/map-checkpoint/v1\0"); h.update(context);
    h.update((count as u64).to_be_bytes()); h.update(root);
    Checkpoint { count, root: h.finalize().into() }
}
pub(crate) fn empty_map_checkpoint(context: &Hash) -> Checkpoint { wrapped(context, 0, empty_map(context)) }
fn direction(key: &Hash, bit: u16) -> usize { ((key[bit as usize / 8] >> (7 - bit % 8)) & 1) as usize }
fn differing_bit(a: &Hash, b: &Hash) -> (Option<u16>, usize) {
    for (index, (&a, &b)) in a.iter().zip(b).enumerate() {
        let difference = a ^ b;
        if difference != 0 { return (Some((8 * index) as u16 + difference.leading_zeros() as u16), index + 1); }
    }
    (None, 32)
}

/// Low bit distinguishes disjoint leaf/branch arenas. No pointer tagging or
/// unsafe code; overflow is checked before allocation or publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NodeRef(usize);
impl NodeRef {
    fn new(index: usize, leaf: bool) -> Result<Self, ArchiveError> {
        Ok(Self(index.checked_mul(2).and_then(|i| i.checked_add(usize::from(leaf))).ok_or(ArchiveError::SizeOverflow)?))
    }
    fn leaf(self) -> bool { self.0 & 1 != 0 }
    fn index(self) -> usize { self.0 >> 1 }
}
#[derive(Clone, Copy, Debug)]
struct Leaf { count: usize, head: Hash, last_position: usize, hash: Hash, postings: usize }
#[derive(Clone, Copy, Debug)]
struct Branch { bit: u16, children: [NodeRef; 2], hash: Hash }
#[derive(Clone, Copy, Debug)]
struct Snapshot { node: NodeRef, checkpoint: Hash }
#[derive(Debug)]
struct Postings { first: usize, tail: Option<Box<Segments<usize>>> }
impl Postings {
    fn len(&self) -> usize { 1 + self.tail.as_ref().map_or(0, |tail| tail.len()) }
    fn prefix(&self, count: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::once(self.first).take(count.min(1)).chain(
            self.tail.iter().flat_map(|tail| tail.iter().copied()).take(count.saturating_sub(1)))
    }
    fn heap_bytes(&self) -> usize {
        self.tail.as_ref().map_or(0, |tail| std::mem::size_of::<Segments<usize>>() + tail.heap_bytes())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MapAppendWork {
    pub branch_reads: usize,
    pub source_event_reads: usize,
    pub key_bytes_scanned: usize,
    pub copied_branches: usize,
    pub new_key: bool,
    pub hashes: usize,
    pub storage: SegmentWork,
    pub posting_tail_allocations: usize,
    pub temporary_path_capacity: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MapWork {
    pub appends: usize,
    pub branch_reads: usize,
    pub source_event_reads: usize,
    pub copied_branches: usize,
    pub hashes: usize,
    pub storage: SegmentWork,
    pub posting_tail_allocations: usize,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MapQueryWork { pub branch_reads: usize, pub source_event_reads: usize, pub posting_reads: usize, pub output: usize }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MapMemory {
    pub leaves: usize,
    pub branches: usize,
    pub snapshots: usize,
    pub events: usize,
    pub posting_objects: usize,
    pub posting_tails: usize,
    pub leaf_nodes: usize,
    pub branch_nodes: usize,
    pub distinct_keys: usize,
}
impl MapMemory {
    pub fn heap_bytes(self) -> usize { self.leaves + self.branches + self.snapshots + self.events + self.posting_objects + self.posting_tails }
}

#[derive(Debug)]
pub struct PersistentHistoryMap {
    context: Hash,
    empty_checkpoint: Checkpoint,
    current: Option<NodeRef>,
    leaves: Segments<Leaf>,
    branches: Segments<Branch>,
    snapshots: Segments<Snapshot>,
    events: Segments<Event>,
    postings: Segments<Postings>,
    work: MapWork,
    failed: bool,
}
impl PersistentHistoryMap {
    pub fn new(context: Hash) -> Self {
        let empty = empty_map(&context);
        Self { context, empty_checkpoint: wrapped(&context, 0, empty), current: None,
            leaves: Segments::default(), branches: Segments::default(), snapshots: Segments::default(),
            events: Segments::default(), postings: Segments::default(), work: MapWork { hashes: 2, ..Default::default() }, failed: false }
    }
    pub fn len(&self) -> usize { self.snapshots.len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
    pub fn distinct(&self) -> usize { self.postings.len() }
    pub fn work(&self) -> MapWork { self.work }
    pub(crate) fn source_event(&self, position: usize) -> Option<Event> { self.events.get(position).copied() }
    pub fn memory(&self) -> MapMemory {
        MapMemory { leaves: self.leaves.heap_bytes(), branches: self.branches.heap_bytes(), snapshots: self.snapshots.heap_bytes(),
            events: self.events.heap_bytes(), posting_objects: self.postings.heap_bytes(),
            posting_tails: self.postings.iter().map(Postings::heap_bytes).sum(),
            leaf_nodes: self.leaves.len(), branch_nodes: self.branches.len(), distinct_keys: self.postings.len() }
    }
    fn hash(&self, node: NodeRef) -> Hash {
        if node.leaf() { self.leaves[node.index()].hash } else { self.branches[node.index()].hash }
    }
    // The immutable event at THIS snapshot's last position binds both omitted
    // digests. Later appends cannot change its key or latest-record payload.
    fn terminal(&self, leaf: &Leaf) -> (Hash, HistoryValue) {
        let event = self.events[leaf.last_position];
        (event.key, HistoryValue { count: leaf.count, head: leaf.head,
            last: Occurrence { position: leaf.last_position, record: event.record } })
    }
    fn lookup(&self, mut node: Option<NodeRef>, key: &Hash) -> (Option<NodeRef>, Vec<usize>) {
        let mut path = Vec::new();
        while let Some(value) = node {
            if value.leaf() { break; }
            let branch = self.branches[value.index()];
            path.push(value.index());
            node = Some(branch.children[direction(key, branch.bit)]);
        }
        (node, path)
    }
    fn add_branch(&mut self, bit: u16, children: [NodeRef; 2], work: &mut MapAppendWork) -> Result<NodeRef, ArchiveError> {
        let reference = NodeRef::new(self.branches.len(), false)?;
        let hash = branch_hash(&self.context, bit, [self.hash(children[0]), self.hash(children[1])]);
        work.hashes += 1;
        work.copied_branches += 1;
        work.storage += self.branches.push(Branch { bit, children, hash })?;
        Ok(reference)
    }
    pub fn append(&mut self, event: Event) -> Result<MapAppendWork, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        self.failed = true;
        let count = self.len().checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let position = count - 1;
        let occurrence = Occurrence { position, record: event.record };
        let (terminal, path) = self.lookup(self.current, &event.key);
        let mut work = MapAppendWork { branch_reads: path.len(), temporary_path_capacity: path.capacity(), ..Default::default() };
        let difference = terminal.and_then(|node| {
            let old_key = self.events[self.leaves[node.index()].last_position].key;
            work.source_event_reads += 1;
            let (bit, scanned) = differing_bit(&event.key, &old_key);
            work.key_bytes_scanned = scanned;
            bit
        });
        let existing = terminal.filter(|_| difference.is_none()).map(|node| self.leaves[node.index()]);
        let (postings, prior_count, prior_head) = if let Some(leaf) = existing {
            let postings = &mut self.postings[leaf.postings];
            if postings.len() != leaf.count { return Err(ArchiveError::Invariant); }
            if postings.tail.is_none() { postings.tail = Some(Box::new(Segments::default())); work.posting_tail_allocations += 1; }
            work.storage += postings.tail.as_mut().unwrap().push(position)?;
            (leaf.postings, leaf.count, leaf.head)
        } else {
            work.new_key = true;
            work.hashes += 1;
            let id = self.postings.len();
            work.storage += self.postings.push(Postings { first: position, tail: None })?;
            (id, 0, empty_chain(&self.context, &event.key))
        };
        let history_count = prior_count.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let value = HistoryValue { count: history_count, head: chain_step(&self.context, &event.key, prior_head, history_count, occurrence), last: occurrence };
        let leaf_ref = NodeRef::new(self.leaves.len(), true)?;
        work.storage += self.leaves.push(Leaf { count: value.count, head: value.head, last_position: position,
            hash: leaf_hash(&self.context, &event.key, value), postings })?;
        work.hashes += 2;
        let mut root = leaf_ref;
        let copy_count = if let Some(bit) = difference {
            let cut = path.partition_point(|&index| self.branches[index].bit < bit);
            let old_subtree = if cut < path.len() { NodeRef::new(path[cut], false)? } else { terminal.ok_or(ArchiveError::Invariant)? };
            let mut children = [old_subtree; 2];
            children[direction(&event.key, bit)] = root;
            root = self.add_branch(bit, children, &mut work)?;
            cut
        } else { path.len() };
        for &index in path[..copy_count].iter().rev() {
            let old = self.branches[index];
            let mut children = old.children;
            children[direction(&event.key, old.bit)] = root;
            root = self.add_branch(old.bit, children, &mut work)?;
        }
        let checkpoint = wrapped(&self.context, count, self.hash(root));
        work.hashes += 1;
        work.storage += self.events.push(event)?;
        work.storage += self.snapshots.push(Snapshot { node: root, checkpoint: checkpoint.root })?;
        self.current = Some(root);
        self.work.appends += 1;
        self.work.branch_reads += work.branch_reads;
        self.work.source_event_reads += work.source_event_reads;
        self.work.copied_branches += work.copied_branches;
        self.work.hashes += work.hashes;
        self.work.storage += work.storage;
        self.work.posting_tail_allocations += work.posting_tail_allocations;
        self.failed = false;
        Ok(work)
    }
    pub fn checkpoint(&self, count: usize) -> Result<Checkpoint, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); }
        if count == 0 { return Ok(self.empty_checkpoint); }
        let snapshot = self.snapshots.get(count - 1).ok_or(ArchiveError::OutsideHistory)?;
        Ok(Checkpoint { count, root: snapshot.checkpoint })
    }
    fn query(&self, count: usize, key: &Hash) -> Result<(MapProof, Option<&Leaf>, MapQueryWork), ArchiveError> {
        self.checkpoint(count)?;
        let node = if count == 0 { None } else { Some(self.snapshots[count - 1].node) };
        let (terminal, indices) = self.lookup(node, key);
        let leaf = terminal.map(|node| &self.leaves[node.index()]);
        let work = MapQueryWork { branch_reads: indices.len(), source_event_reads: usize::from(leaf.is_some()), ..Default::default() };
        let path = indices.into_iter().map(|index| {
            let branch = self.branches[index];
            MapStep { bit: branch.bit, sibling: self.hash(branch.children[1 - direction(key, branch.bit)]) }
        }).collect();
        let terminal = leaf.map(|leaf| self.terminal(leaf));
        let matched = leaf.filter(|_| terminal.is_some_and(|(stored, _)| stored == *key));
        Ok((MapProof { terminal, path }, matched, work))
    }
    pub fn prove_map(&self, count: usize, key: &Hash) -> Result<(MapProof, MapQueryWork), ArchiveError> {
        let (proof, _, work) = self.query(count, key)?;
        Ok((proof, work))
    }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(MapHistoryProof, MapQueryWork), ArchiveError> {
        let (map, leaf, mut work) = self.query(count, key)?;
        let mut occurrences = Vec::new();
        if let Some(leaf) = leaf {
            let postings = &self.postings[leaf.postings];
            if postings.len() < leaf.count { return Err(ArchiveError::Invariant); }
            occurrences.reserve_exact(leaf.count);
            for position in postings.prefix(leaf.count) {
                let event = self.events.get(position).ok_or(ArchiveError::Invariant)?;
                occurrences.push(Occurrence { position, record: event.record });
                work.posting_reads += 1;
                work.source_event_reads += 1;
            }
        }
        work.output = occurrences.len();
        Ok((MapHistoryProof { map, occurrences }, work))
    }
}

/// Authenticates a lookup under an already trusted historical map checkpoint.
/// Outer None rejects; Some(None) means absence. Source-to-map truth and global
/// chronology are separate obligations, not supplied by this hash path.
pub fn verify_map(context: &Hash, cp: Checkpoint, key: &Hash, proof: &MapProof) -> Option<Option<HistoryValue>> {
    let (computed, value) = map_commitment(context, cp.count, key, proof)?;
    (computed == cp).then_some(value)
}

pub(crate) fn map_commitment(context: &Hash, count: usize, key: &Hash, proof: &MapProof) -> Option<(Checkpoint, Option<HistoryValue>)> {
    if proof.path.len() > 256 || proof.path.iter().any(|step| step.bit >= 256)
        || proof.path.windows(2).any(|pair| pair[0].bit >= pair[1].bit) { return None; }
    let (mut root, value) = match proof.terminal {
        None if proof.path.is_empty() && count == 0 => (empty_map(context), None),
        Some((terminal, value)) if value.count > 0 && value.last.position < count
            && value.count <= value.last.position + 1
            && proof.path.iter().all(|step| direction(&terminal, step.bit) == direction(key, step.bit)) => {
                (leaf_hash(context, &terminal, value), (terminal == *key).then_some(value))
            },
        _ => return None,
    };
    for step in proof.path.iter().rev() {
        let mut children = [step.sibling; 2]; children[direction(key, step.bit)] = root;
        root = branch_hash(context, step.bit, children);
    }
    Some((wrapped(context, count, root), value))
}
pub fn verify_map_latest(context: &Hash, cp: Checkpoint, key: &Hash, proof: &MapProof) -> Option<Option<Occurrence>> {
    Some(verify_map(context, cp, key, proof)?.map(|value| value.last))
}
pub fn verify_map_suffix_absence(context: &Hash, cp: Checkpoint, key: &Hash, start: usize, proof: &MapProof) -> bool {
    if start > cp.count { return false; }
    match verify_map_latest(context, cp, key, proof) {
        Some(None) => true,
        Some(Some(last)) => last.position < start,
        None => false,
    }
}
pub fn verify_map_history<'a>(context: &Hash, cp: Checkpoint, key: &Hash, proof: &'a MapHistoryProof) -> Option<&'a [Occurrence]> {
    verify_history_chain(context, cp.count, key, verify_map(context, cp, key, &proof.map)?, &proof.occurrences)
}

pub(crate) fn verify_history_chain<'a>(context: &Hash, count: usize, key: &Hash, value: Option<HistoryValue>, occurrences: &'a [Occurrence]) -> Option<&'a [Occurrence]> {
    match value {
        None if occurrences.is_empty() => Some(occurrences),
        Some(value) if value.count == occurrences.len() => {
            let mut head = empty_chain(context, key);
            let mut previous = None;
            for (index, &occurrence) in occurrences.iter().enumerate() {
                if occurrence.position >= count || previous.is_some_and(|position| position >= occurrence.position) { return None; }
                head = chain_step(context, key, head, index + 1, occurrence);
                previous = Some(occurrence.position);
            }
            (head == value.head && occurrences.last() == Some(&value.last)).then_some(occurrences)
        }
        _ => None,
    }
}

#[path = "current_map.rs"]
mod current;
pub use current::{CurrentMapAppendWork, CurrentMapMemory};
pub(crate) use current::CurrentHistoryMap;

#[path = "map_transition.rs"]
mod transition;
pub use transition::{MapTransitionWork, verify_map_transition};

#[cfg(test)]
#[path = "persistent_map_tests.rs"]
mod tests;
