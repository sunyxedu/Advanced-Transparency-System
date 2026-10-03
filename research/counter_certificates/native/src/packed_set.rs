//! Authenticated two-bit orientation/occupancy cells for a static key set.
//! A forward opening authenticates a physical slot, not exact membership.
//! Source authentication and semantic replay are required by the enclosing log.
use std::mem::size_of;
use sha2::{Digest, Sha256};
use crate::Hash;

pub(crate) const KEY_DOMAIN: &[u8] = b"ats-packed-set/key/v1\0";
const BLOCK_DOMAIN: &[u8] = b"ats-packed-set/block/v1\0";
const NODE_DOMAIN: &[u8] = b"ats-packed-set/node/v1\0";
pub(crate) const ROOT_DOMAIN: &[u8] = b"ats-packed-set/root/v1\0";
const CELLS_PER_BLOCK: usize = 128;
const OCCUPANCY: u64 = 0xaaaaaaaaaaaaaaaa;
type Block = [u64; 4];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackedSetError { Empty, KeyOrder, SizeOverflow, Allocation, Invariant, WrongPhase, Incomplete, Failed }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Geometry { part: usize, vertices: usize, blocks: usize, nodes: usize }
fn geometry(distinct: usize) -> Option<Geometry> {
    if distinct == 0 { return None; }
    let part = distinct.checked_mul(2)?.checked_next_power_of_two()?;
    let vertices = part.checked_mul(2)?;
    let blocks = vertices.div_ceil(CELLS_PER_BLOCK);
    let nodes = blocks.checked_mul(2)?.checked_sub(1)?;
    Some(Geometry { part, vertices, blocks, nodes })
}
fn endpoints(seed: &Hash, key: &Hash, part: usize) -> [usize; 2] {
    let mut h = Sha256::new(); h.update(KEY_DOMAIN); h.update(seed); h.update(key);
    let bytes = h.finalize();
    [u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize & (part - 1),
        part + (u64::from_be_bytes(bytes[8..16].try_into().unwrap()) as usize & (part - 1))]
}
fn block_hash(vertices: usize, index: usize, block: &Block) -> Hash {
    let mut h = Sha256::new(); h.update(BLOCK_DOMAIN);
    h.update((vertices as u64).to_be_bytes()); h.update((index as u64).to_be_bytes());
    for word in block { h.update(word.to_le_bytes()); }
    h.finalize().into()
}
fn parent_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new(); h.update(NODE_DOMAIN); h.update(left); h.update(right); h.finalize().into()
}
fn cell(blocks: &[Block], vertex: usize) -> u8 {
    ((blocks[vertex / CELLS_PER_BLOCK][vertex % CELLS_PER_BLOCK / 32] >> (2 * (vertex % 32))) & 3) as u8
}
fn set_cell(blocks: &mut [Block], vertex: usize, value: u8) {
    let word = &mut blocks[vertex / CELLS_PER_BLOCK][vertex % CELLS_PER_BLOCK / 32];
    let offset = 2 * (vertex % 32);
    *word = (*word & !(3u64 << offset)) | ((value as u64) << offset);
}
fn reserved<T>(length: usize) -> Result<Vec<T>, PackedSetError> {
    length.checked_mul(size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(PackedSetError::SizeOverflow)?;
    let mut values = Vec::new();
    values.try_reserve_exact(length).map_err(|_| PackedSetError::Allocation)?;
    Ok(values)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackedSetRoot { pub distinct: usize, pub seed: Hash, pub hash: Hash }
impl PackedSetRoot {
    pub fn vertices(self) -> Option<usize> { Some(geometry(self.distinct)?.vertices) }
    pub fn valid(self) -> bool { geometry(self.distinct).is_some() }
    /// The enclosing protocol must authenticate this digest (or all fields)
    /// and bind its interval/source semantics by independent reconstruction.
    pub fn commitment(self, context: &Hash) -> Option<Hash> {
        geometry(self.distinct)?;
        let mut h = Sha256::new(); h.update(ROOT_DOMAIN); h.update(context);
        h.update((self.distinct as u64).to_be_bytes()); h.update(self.seed); h.update(self.hash);
        Some(h.finalize().into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackedSetBlockProof { pub block: usize, pub data: [u64; 4], pub siblings: Vec<Hash> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackedSetOpening { pub endpoints: [PackedSetBlockProof; 2] }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackedSetSlot { pub vertex: usize, pub occupied: bool }

fn verify_cell(root: PackedSetRoot, g: Geometry, vertex: usize, proof: &PackedSetBlockProof) -> Option<u8> {
    if proof.block != vertex / CELLS_PER_BLOCK || proof.siblings.len() != g.blocks.trailing_zeros() as usize { return None; }
    if g.vertices < CELLS_PER_BLOCK {
        for (index, &word) in proof.data.iter().enumerate() {
            let bits = (2 * g.vertices).saturating_sub(64 * index).min(64);
            if bits < 64 && word >> bits != 0 { return None; }
        }
    }
    let mut hash = block_hash(g.vertices, proof.block, &proof.data);
    let mut at = g.blocks - 1 + proof.block;
    for sibling in &proof.siblings {
        hash = if at & 1 == 1 { parent_hash(&hash, sibling) } else { parent_hash(sibling, &hash) };
        at = (at - 1) / 2;
    }
    if at != 0 || hash != root.hash { return None; }
    Some(((proof.data[vertex % CELLS_PER_BLOCK / 32] >> (2 * (vertex % 32))) & 3) as u8)
}

/// The root must already be authenticated. Nonmembers can select occupied
/// slots; this function alone is neither membership nor nonmembership proof.
pub fn verify_packed_set_slot(root: PackedSetRoot, key: &Hash, proof: &PackedSetOpening) -> Option<PackedSetSlot> {
    let g = geometry(root.distinct)?;
    let ends = endpoints(&root.seed, key, g.part);
    let values = [verify_cell(root, g, ends[0], &proof.endpoints[0])?,
        verify_cell(root, g, ends[1], &proof.endpoints[1])?];
    let side = ((values[0] ^ values[1]) & 1) as usize;
    Some(PackedSetSlot { vertex: ends[side], occupied: values[side] & 2 != 0 })
}

/// Physical collision relation only. The caller must additionally authenticate
/// `owner` as a source key in this interval and audit assignment injectivity.
pub fn verify_packed_set_collision(root: PackedSetRoot, query: &Hash, query_proof: &PackedSetOpening,
    owner: &Hash, owner_proof: &PackedSetOpening) -> bool
{
    if query == owner { return false; }
    let Some(a) = verify_packed_set_slot(root, query, query_proof) else { return false; };
    let Some(b) = verify_packed_set_slot(root, owner, owner_proof) else { return false; };
    a == b && a.occupied
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackedSetMemory {
    pub cell_bits: usize, pub padded_block_bits: usize, pub hash_nodes: usize,
    pub rank_entries: usize, pub heap_bytes: usize, pub header_bytes: usize,
}
#[derive(Debug)]
pub struct PackedSetTable {
    distinct: usize, seed: Hash, blocks: Vec<Block>, nodes: Vec<Hash>,
    // Untrusted producer helper, never used by detached verification/opening.
    ranks: Vec<usize>,
}
impl PackedSetTable {
    pub fn root(&self) -> PackedSetRoot { PackedSetRoot { distinct: self.distinct, seed: self.seed, hash: self.nodes[0] } }
    pub fn slot(&self, key: &Hash) -> PackedSetSlot {
        let g = geometry(self.distinct).expect("constructed geometry");
        let ends = endpoints(&self.seed, key, g.part);
        let values = [cell(&self.blocks, ends[0]), cell(&self.blocks, ends[1])];
        let side = ((values[0] ^ values[1]) & 1) as usize;
        PackedSetSlot { vertex: ends[side], occupied: values[side] & 2 != 0 }
    }
    pub fn ordinal(&self, key: &Hash) -> Option<usize> {
        self.ordinal_for_slot(self.slot(key))
    }
    pub(crate) fn ordinal_for_slot(&self, slot: PackedSetSlot) -> Option<usize> {
        if !slot.occupied || slot.vertex >= geometry(self.distinct)?.vertices { return None; }
        let block = slot.vertex / CELLS_PER_BLOCK;
        let word = slot.vertex % CELLS_PER_BLOCK / 32;
        let mut before = *self.ranks.get(block)?;
        for &value in &self.blocks[block][..word] { before = before.checked_add((value & OCCUPANCY).count_ones() as usize)?; }
        let mask = (1u64 << (2 * (slot.vertex % 32))) - 1;
        before = before.checked_add((self.blocks[block][word] & OCCUPANCY & mask).count_ones() as usize)?;
        (before < self.distinct).then_some(before)
    }
    pub fn open(&self, key: &Hash) -> PackedSetOpening {
        let g = geometry(self.distinct).expect("constructed geometry");
        PackedSetOpening { endpoints: endpoints(&self.seed, key, g.part).map(|vertex| {
            let block = vertex / CELLS_PER_BLOCK;
            let mut at = g.blocks - 1 + block;
            let mut siblings = Vec::with_capacity(g.blocks.trailing_zeros() as usize);
            while at != 0 {
                siblings.push(self.nodes[if at & 1 == 1 { at + 1 } else { at - 1 }]);
                at = (at - 1) / 2;
            }
            PackedSetBlockProof { block, data: self.blocks[block], siblings }
        }) }
    }
    pub fn memory(&self) -> PackedSetMemory {
        let g = geometry(self.distinct).expect("constructed geometry");
        PackedSetMemory { cell_bits: 2 * g.vertices, padded_block_bits: 256 * self.blocks.len(),
            hash_nodes: self.nodes.len(), rank_entries: self.ranks.len(),
            heap_bytes: self.blocks.capacity() * size_of::<Block>() + self.nodes.capacity() * size_of::<Hash>()
                + self.ranks.capacity() * size_of::<usize>(), header_bytes: size_of::<Self>() }
    }
}

#[path = "packed_set_build.rs"]
mod build;
pub use build::{PackedSetJob, PackedSetMode, PackedSetProduct, PackedSetStage, PackedSetWork};

#[cfg(test)]
#[path = "packed_set_tests.rs"]
mod tests;
