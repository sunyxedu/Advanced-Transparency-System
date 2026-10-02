//! One-trial static perfect assignment with authenticated physical-slot counts.
//! Peeling and perfect hashing are established techniques. A successful table
//! has exact counts for present keys; non-members may select occupied slots.
//! Exact dictionary answers additionally require source/group authentication
//! and full semantic audit. This component supplies no RNG or retry scheduler.
use std::mem::size_of;
use ats_grouped_catalog_research::{SelectBuildWork, SelectIndex};
use sha2::{Digest, Sha256};
use crate::{Error, Hash, WideBuildWork, WideCounterProof, WideCounterRoot, WideCounterTree, verify_wide_counter};

const KEY_DOMAIN: &[u8] = b"ats-perfect-slots/key/v1\0";
const ROOT_DOMAIN: &[u8] = b"ats-perfect-slots/root/v1\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerfectSlotError {
    Empty, KeyOrder, ZeroCount, SizeOverflow, Allocation, Invariant, Failed, Incomplete, WrongPhase,
    Counter(Error), CounterBuild(crate::CounterBuildError), Select(ats_grouped_catalog_research::SelectError),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectSlotBuildWork {
    pub graph_vertices: usize, pub key_hashes: usize, pub queue_pops: usize,
    pub peeled_edges: usize, pub orientation_assignments: usize,
    pub orientation: WideBuildWork, pub counters: WideBuildWork, pub pivots: SelectBuildWork,
}
impl PerfectSlotBuildWork {
    pub fn hashes(self) -> usize { self.key_hashes + self.orientation.hashes() + self.counters.hashes() }
    pub fn hashed_bytes(self) -> u128 {
        self.key_hashes as u128 * (KEY_DOMAIN.len() + 64) as u128
            + self.orientation.hashed_bytes + self.counters.hashed_bytes
    }
    pub fn sha256_compressions(self) -> u128 {
        self.key_hashes as u128 * (KEY_DOMAIN.len() as u128 + 64 + 9).div_ceil(64)
            + self.orientation.sha256_compressions + self.counters.sha256_compressions
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectSlotRoot {
    pub distinct: usize, pub seed: Hash,
    pub orientation: WideCounterRoot, pub counters: WideCounterRoot,
}
fn part_size(distinct: usize) -> Option<usize> {
    if distinct == 0 { return None; }
    distinct.checked_mul(2)?.checked_next_power_of_two()
}
fn endpoints(seed: &Hash, key: &Hash, part: usize) -> [usize; 2] {
    let mut h = Sha256::new(); h.update(KEY_DOMAIN); h.update(seed); h.update(key);
    let bytes = h.finalize();
    [u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize & (part - 1),
        part + (u64::from_be_bytes(bytes[8..16].try_into().unwrap()) as usize & (part - 1))]
}
impl PerfectSlotRoot {
    pub fn vertices(self) -> Option<usize> { part_size(self.distinct)?.checked_mul(2) }
    pub fn source_count(self) -> Option<usize> { self.counters.total() }
    pub fn valid(self) -> bool {
        let Some(vertices) = self.vertices() else { return false; };
        self.orientation.block_bits == 256 && self.counters.block_bits == 256
            && self.orientation.counters() == Some(vertices) && self.counters.counters() == Some(vertices)
            && self.orientation.total().is_some_and(|ones| ones <= vertices)
            && self.source_count().is_some_and(|count| self.distinct <= count)
    }
    /// The caller must authenticate this context-bound digest, or bind every
    /// root field equivalently in its enclosing interval/checkpoint commitment.
    pub fn commitment(self, context: &Hash) -> Option<Hash> {
        if !self.valid() { return None; }
        let mut h = Sha256::new(); h.update(ROOT_DOMAIN); h.update(context);
        h.update((self.distinct as u64).to_be_bytes()); h.update(self.seed);
        for root in [self.orientation, self.counters] {
            for value in [root.block_bits as usize, root.bit_len, root.node.ones] { h.update((value as u64).to_be_bytes()); }
            h.update(root.node.hash);
        }
        Some(h.finalize().into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerfectSlotOpening {
    pub bits: [bool; 2], pub orientation: [WideCounterProof; 2],
    pub count: usize, pub counter: WideCounterProof,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectSlotValue { pub vertex: usize, pub count: usize }

/// Requires an authenticated root. The result is a selected physical slot,
/// whose count can belong to another key when the query key is absent.
pub fn verify_perfect_slot(root: PerfectSlotRoot, key: &Hash, proof: &PerfectSlotOpening) -> Option<PerfectSlotValue> {
    if !root.valid() { return None; }
    let ends = endpoints(&root.seed, key, part_size(root.distinct)?);
    for i in 0..2 {
        if !verify_wide_counter(root.orientation, ends[i], usize::from(proof.bits[i]), &proof.orientation[i]) { return None; }
    }
    let vertex = ends[usize::from(proof.bits[0] ^ proof.bits[1])];
    verify_wide_counter(root.counters, vertex, proof.count, &proof.counter)
        .then_some(PerfectSlotValue { vertex, count: proof.count })
}

/// Only checks a positive equal-slot relation. To infer query-key absence,
/// the enclosing protocol must authenticate `other` as a genuine source key
/// and establish injectivity/count correctness by semantic audit.
pub fn verify_perfect_slot_collision(root: PerfectSlotRoot, query: &Hash, query_proof: &PerfectSlotOpening,
    other: &Hash, other_proof: &PerfectSlotOpening) -> bool
{
    if query == other { return false; }
    let Some(a) = verify_perfect_slot(root, query, query_proof) else { return false; };
    let Some(b) = verify_perfect_slot(root, other, other_proof) else { return false; };
    a == b && a.count > 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectSlotMemory {
    pub orientation_bits: usize, pub counter_bits: usize, pub helper_orientation_bits: usize,
    pub pivot_payload_bits: usize, pub authenticated_nodes: usize,
    pub heap_bytes: usize, pub header_bytes: usize,
}

#[derive(Debug)]
pub struct PerfectSlotTable {
    distinct: usize, seed: Hash, orientation: WideCounterTree, counters: WideCounterTree,
    // Both fields are untrusted prover helpers. No full-width keys or counts
    // are retained. `open` reads the committed orientation, not this helper.
    helper_orientation: Vec<u64>, pivots: SelectIndex,
}

fn reserved<T>(length: usize) -> Result<Vec<T>, PerfectSlotError> {
    length.checked_mul(size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(PerfectSlotError::SizeOverflow)?;
    let mut result = Vec::new();
    result.try_reserve_exact(length).map_err(|_| PerfectSlotError::Allocation)?; Ok(result)
}
fn zeroed(length: usize) -> Result<Vec<usize>, PerfectSlotError> {
    let mut result = reserved(length)?; result.resize(length, 0); Ok(result)
}

// Common deterministic graph assignment; no producer's table is consumed by
// replay. Source-derived keys/counts are supplied independently by each caller.
struct Assignment { values: Vec<usize>, counts: Vec<usize>, total: usize }
struct AssignmentTrial { assignment: Option<Assignment>, work: PerfectSlotBuildWork, peak_heap_bytes: usize }
fn assign(entries: &[(Hash, usize)], seed: Hash) -> Result<AssignmentTrial, PerfectSlotError> {
    if entries.is_empty() { return Err(PerfectSlotError::Empty); }
    let distinct = entries.len();
    let part = part_size(distinct).ok_or(PerfectSlotError::SizeOverflow)?;
    let vertices = part.checked_mul(2).ok_or(PerfectSlotError::SizeOverflow)?;
    let mut total = 0usize;
    for (i, &(key, count)) in entries.iter().enumerate() {
        if i > 0 && entries[i - 1].0 >= key { return Err(PerfectSlotError::KeyOrder); }
        if count == 0 { return Err(PerfectSlotError::ZeroCount); }
        total = total.checked_add(count).ok_or(PerfectSlotError::SizeOverflow)?;
    }
    total.checked_add(vertices).and_then(|n| n.checked_add(1)).ok_or(PerfectSlotError::SizeOverflow)?;
    vertices.checked_mul(2).and_then(|n| n.checked_add(1)).ok_or(PerfectSlotError::SizeOverflow)?;
    let mut degree = zeroed(vertices)?; let mut edge_xor = zeroed(vertices)?;
    let mut edges = reserved(distinct)?;
    let mut work = PerfectSlotBuildWork { graph_vertices: vertices, ..Default::default() };
    for (i, (key, _)) in entries.iter().enumerate() {
        let edge = endpoints(&seed, key, part); work.key_hashes += 1;
        for v in edge { degree[v] += 1; edge_xor[v] ^= i; }
        edges.push(edge);
    }
    let mut queue = reserved(vertices)?;
    for (v, &value) in degree.iter().enumerate() { if value == 1 { queue.push(v); } }
    let mut order = reserved(distinct)?; let mut cursor = 0;
    while cursor < queue.len() {
        let v = queue[cursor]; cursor += 1; work.queue_pops += 1;
        if degree[v] != 1 { continue; }
        let edge = edge_xor[v]; order.push((edge, v)); work.peeled_edges += 1;
        for u in edges[edge] { degree[u] -= 1; edge_xor[u] ^= edge; if degree[u] == 1 { queue.push(u); } }
    }
    let mut peak_heap_bytes = (degree.capacity() + edge_xor.capacity() + queue.capacity()) * size_of::<usize>()
        + edges.capacity() * size_of::<[usize; 2]>() + order.capacity() * size_of::<(usize, usize)>();
    if order.len() != distinct { return Ok(AssignmentTrial { assignment: None, work, peak_heap_bytes }); }
    drop(degree); drop(edge_xor); drop(queue);
    let mut values = zeroed(vertices)?; let mut counts = zeroed(vertices)?;
    peak_heap_bytes = peak_heap_bytes.max((values.capacity() + counts.capacity()) * size_of::<usize>()
        + edges.capacity() * size_of::<[usize; 2]>() + order.capacity() * size_of::<(usize, usize)>());
    for &(edge, pivot) in order.iter().rev() {
        let side = usize::from(pivot >= part); let other = edges[edge][1 - side];
        values[pivot] = side ^ values[other]; work.orientation_assignments += 1;
        if counts[pivot] != 0 { return Err(PerfectSlotError::Invariant); }
        counts[pivot] = entries[edge].1;
    }
    Ok(AssignmentTrial { assignment: Some(Assignment { values, counts, total }), work, peak_heap_bytes })
}

#[path = "perfect_slot_root.rs"]
mod root;
pub use root::PerfectSlotRootWork;

#[path = "perfect_slot_job.rs"]
mod job;
pub use job::{PerfectSlotJob, PerfectSlotJobWork, PerfectSlotMode, PerfectSlotProduct, PerfectSlotStage};

impl PerfectSlotTable {
    /// One explicitly supplied seed, over strictly increasing distinct keys and
    /// positive counts. A cyclic trial returns None, with its work; no table is
    /// published and no automatic retry occurs. Construction is synchronous.
    pub fn attempt(entries: &[(Hash, usize)], seed: Hash)
        -> Result<(Option<Self>, PerfectSlotBuildWork), PerfectSlotError>
    {
        let AssignmentTrial { assignment, mut work, .. } = assign(entries, seed)?;
        let Some(Assignment { values, counts, .. }) = assignment else { return Ok((None, work)); };
        let distinct = entries.len(); let vertices = counts.len();
        let mut positions = reserved(distinct)?;
        for (vertex, &count) in counts.iter().enumerate() { if count > 0 { positions.push(vertex); } }
        let (pivots, pivot_work) = SelectIndex::new_owned(vertices, positions).map_err(|_| PerfectSlotError::Invariant)?;
        work.pivots = pivot_work;
        let mut helper_orientation = reserved(vertices.div_ceil(64))?;
        helper_orientation.resize(vertices.div_ceil(64), 0u64);
        for (v, &value) in values.iter().enumerate() { helper_orientation[v / 64] |= (value as u64) << (v % 64); }
        let (orientation, orientation_work) = WideCounterTree::build(&values, 256).map_err(PerfectSlotError::Counter)?;
        let (counters, count_work) = WideCounterTree::build(&counts, 256).map_err(PerfectSlotError::Counter)?;
        work.orientation = orientation_work; work.counters = count_work;
        Ok((Some(Self { distinct, seed, orientation, counters, helper_orientation, pivots }), work))
    }
    pub fn root(&self) -> PerfectSlotRoot {
        PerfectSlotRoot { distinct: self.distinct, seed: self.seed,
            orientation: self.orientation.root(), counters: self.counters.root() }
    }
    pub fn vertex(&self, key: &Hash) -> usize {
        let ends = endpoints(&self.seed, key, part_size(self.distinct).unwrap());
        let bits = ends.map(|v| (self.helper_orientation[v / 64] >> (v % 64)) & 1);
        ends[(bits[0] ^ bits[1]) as usize]
    }
    /// Minimal ordinal derived from an untrusted occupied-slot helper. The
    /// caller can compose this with source representatives to form a permutation.
    pub fn ordinal(&self, key: &Hash) -> Option<usize> {
        let vertex = self.vertex(key);
        self.pivots.bit(vertex)?.then(|| self.pivots.rank_before(vertex)).flatten()
    }
    pub fn open(&self, key: &Hash) -> Result<PerfectSlotOpening, PerfectSlotError> {
        let ends = endpoints(&self.seed, key, part_size(self.distinct).unwrap());
        let (a, left) = self.orientation.open_counter(ends[0]).map_err(PerfectSlotError::Counter)?;
        let (b, right) = self.orientation.open_counter(ends[1]).map_err(PerfectSlotError::Counter)?;
        if a > 1 || b > 1 { return Err(PerfectSlotError::Invariant); }
        let (count, counter) = self.counters.open_counter(ends[a ^ b]).map_err(PerfectSlotError::Counter)?;
        Ok(PerfectSlotOpening { bits: [a != 0, b != 0], orientation: [left, right], count, counter })
    }
    pub fn memory(&self) -> PerfectSlotMemory {
        PerfectSlotMemory { orientation_bits: self.orientation.root().bit_len, counter_bits: self.counters.root().bit_len,
            helper_orientation_bits: self.root().vertices().unwrap(), pivot_payload_bits: self.pivots.payload_bits(),
            authenticated_nodes: self.orientation.retained_nodes() + self.counters.retained_nodes(),
            heap_bytes: self.orientation.heap_bytes() + self.counters.heap_bytes()
                + self.helper_orientation.capacity() * size_of::<u64>() + self.pivots.allocated_heap_bytes(),
            header_bytes: size_of::<Self>() }
    }
}

#[cfg(test)]
#[path = "perfect_slots_tests.rs"]
mod tests;
