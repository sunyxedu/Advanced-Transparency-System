//! Packed immutable bit fields for shared-seed tables. Private selection uses
//! the native succinct directory; public queries authenticate block ranks.
use std::mem::size_of;
use ats_grouped_catalog_research::SelectIndex;
use sha2::{Digest, Sha256};
use crate::Hash;

pub(crate) const BLOCK: usize = 256;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SharedSeedHashWork {
    pub hashes: usize,
    pub bytes: u128,
    pub compressions: u128,
}

pub(crate) fn hash(context: Hash, role: u8, kind: u8, numbers: &[usize], bytes: &[u8],
                  work: &mut SharedSeedHashWork) -> Hash {
    const DOMAIN: &[u8] = b"ats-shared-seed/v1\0";
    let mut h = Sha256::new();
    h.update(DOMAIN); h.update(context); h.update([role,kind]);
    for &n in numbers { h.update((n as u64).to_be_bytes()); }
    h.update(bytes);
    let length = DOMAIN.len()+32+2+8*numbers.len()+bytes.len();
    work.hashes += 1;
    work.bytes += length as u128;
    work.compressions += (length as u128+9).div_ceil(64);
    h.finalize().into()
}

pub(crate) fn word_bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

pub(crate) fn next_power(n: usize) -> Option<usize> { n.max(1).checked_next_power_of_two() }

#[derive(Debug)]
pub(crate) struct Tree { pub(crate) nodes: Vec<Hash>, pub(crate) length: usize }

impl Tree {
    pub(crate) fn new(context: Hash, role: u8, leaves: Vec<Hash>, work: &mut SharedSeedHashWork) -> Option<Self> {
        let length = leaves.len();
        let size = next_power(length)?;
        size.checked_mul(2)?.checked_mul(size_of::<Hash>()).filter(|&b| b <= isize::MAX as usize)?;
        let mut nodes = vec![[0;32];2*size];
        nodes[size..size+length].copy_from_slice(&leaves);
        for i in length..size { nodes[size+i] = hash(context,role,1,&[length,i],&[],work); }
        for i in (1..size).rev() {
            let mut bytes = [0;64];
            bytes[..32].copy_from_slice(&nodes[2*i]); bytes[32..].copy_from_slice(&nodes[2*i+1]);
            nodes[i] = hash(context,role,2,&[],&bytes,work);
        }
        Some(Self { nodes,length })
    }
    pub(crate) fn root(&self) -> Hash { self.nodes[1] }
    pub(crate) fn open(&self, index: usize) -> Option<Vec<Hash>> {
        if index >= self.length { return None; }
        let mut at = self.nodes.len()/2+index;
        let mut siblings = Vec::new();
        while at > 1 { siblings.push(self.nodes[at^1]); at /= 2; }
        Some(siblings)
    }
    pub(crate) fn heap(&self) -> usize { self.nodes.capacity()*size_of::<Hash>() }
}

pub(crate) fn verify_path(context: Hash, role: u8, length: usize, index: usize, mut leaf: Hash,
                         root: Hash, siblings: &[Hash], work: &mut SharedSeedHashWork) -> bool {
    let Some(size) = next_power(length) else { return false; };
    if index >= length || siblings.len() != size.trailing_zeros() as usize { return false; }
    let mut at = index;
    for sibling in siblings {
        let (left,right) = if at&1 == 0 { (&leaf,sibling) } else { (sibling,&leaf) };
        let mut bytes = [0;64]; bytes[..32].copy_from_slice(left); bytes[32..].copy_from_slice(right);
        leaf = hash(context,role,2,&[],&bytes,work); at /= 2;
    }
    at == 0 && leaf == root
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedSeedBitRoot { pub bit_len: usize, pub ones: usize, pub hash: Hash }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedSeedBitProof {
    pub position: usize,
    pub prefix_ones: usize,
    pub words: [u64;4],
    pub siblings: Vec<Hash>,
}

#[derive(Debug)]
pub(crate) struct Bits {
    pub(crate) root: SharedSeedBitRoot,
    pub(crate) packed: Vec<u64>,
    prefix: Vec<usize>,
    tree: Tree,
    select: SelectIndex,
}

impl Bits {
    pub(crate) fn new(context: Hash, role: u8, length: usize, positions: Vec<usize>,
                      work: &mut SharedSeedHashWork) -> Option<Self> {
        if length == 0 || positions.is_empty() || positions.last().copied()? >= length
            || positions.windows(2).any(|p| p[0] >= p[1]) { return None; }
        let ones = positions.len();
        let words = length.div_ceil(64);
        words.checked_mul(8).filter(|&n| n <= isize::MAX as usize)?;
        let mut packed = vec![0u64;words];
        for &p in &positions { packed[p/64] |= 1 << (p%64); }
        let blocks = length.div_ceil(BLOCK);
        let mut prefix = Vec::with_capacity(blocks);
        let mut leaves = Vec::with_capacity(blocks);
        let mut before = 0;
        for i in 0..blocks {
            prefix.push(before);
            let mut payload = [0;4];
            let slice = &packed[4*i..words.min(4*i+4)];
            payload[..slice.len()].copy_from_slice(slice);
            leaves.push(hash(context,role,0,&[length,ones,i,before],&word_bytes(&payload),work));
            before += payload.iter().map(|w| w.count_ones() as usize).sum::<usize>();
        }
        let tree = Tree::new(context,role,leaves,work)?;
        // SelectIndex accepts arbitrary lengths; it owns its packed directory.
        let select = SelectIndex::new_owned(length,positions).ok()?.0;
        Some(Self { root: SharedSeedBitRoot { bit_len:length,ones,hash:tree.root() },
                    packed,prefix,tree,select })
    }
    pub(crate) fn select(&self, rank: usize) -> Option<usize> { self.select.select(rank) }
    pub(crate) fn bit(&self, p: usize) -> Option<bool> { self.select.bit(p) }
    pub(crate) fn rank(&self, p: usize) -> Option<usize> { self.select.rank_before(p) }
    pub(crate) fn open(&self, p: usize) -> Option<SharedSeedBitProof> {
        if p >= self.root.bit_len { return None; }
        let block = p/BLOCK;
        let mut words = [0;4];
        let slice = &self.packed[4*block..self.packed.len().min(4*block+4)];
        words[..slice.len()].copy_from_slice(slice);
        Some(SharedSeedBitProof { position:p,prefix_ones:self.prefix[block],words,siblings:self.tree.open(block)? })
    }
    pub(crate) fn marker(&self, i: usize) -> Option<SharedSeedBitProof> { self.open(self.select(i)?) }
    pub(crate) fn heap(&self) -> usize {
        self.packed.capacity()*8+self.prefix.capacity()*size_of::<usize>()+self.tree.heap()+self.select.allocated_heap_bytes()
    }
    pub(crate) fn select_heap(&self) -> usize { self.select.allocated_heap_bytes() }
}

pub(crate) fn checked_bit(context: Hash, role: u8, root: SharedSeedBitRoot, proof: &SharedSeedBitProof,
                         work: &mut SharedSeedHashWork) -> Option<(bool,usize)> {
    if root.bit_len == 0 || root.ones == 0 || root.ones > root.bit_len || proof.position >= root.bit_len { return None; }
    let block = proof.position/BLOCK;
    let remaining = root.bit_len.checked_sub(block.checked_mul(BLOCK)?)?.min(BLOCK);
    let count = remaining.div_ceil(64);
    if proof.words[count..].iter().any(|&w| w != 0)
        || (remaining%64 != 0 && proof.words[count-1] >> (remaining%64) != 0) { return None; }
    let pop = proof.words.iter().map(|w| w.count_ones() as usize).sum::<usize>();
    if proof.prefix_ones.checked_add(pop)? > root.ones || (block == 0 && proof.prefix_ones != 0)
        || (block+1 == root.bit_len.div_ceil(BLOCK) && proof.prefix_ones+pop != root.ones) { return None; }
    let leaf = hash(context,role,0,&[root.bit_len,root.ones,block,proof.prefix_ones],&word_bytes(&proof.words),work);
    if !verify_path(context,role,root.bit_len.div_ceil(BLOCK),block,leaf,root.hash,&proof.siblings,work) { return None; }
    let local = proof.position%BLOCK;
    let before = proof.words[..local/64].iter().map(|w| w.count_ones() as usize).sum::<usize>()
        +(proof.words[local/64]&((1u64 << (local%64))-1)).count_ones() as usize;
    Some(((proof.words[local/64] >> (local%64))&1 != 0,proof.prefix_ones+before))
}

pub(crate) fn checked_marker(context: Hash, role: u8, root: SharedSeedBitRoot, ordinal: usize,
                            proof: &SharedSeedBitProof, work: &mut SharedSeedHashWork) -> Option<usize> {
    let (one,rank) = checked_bit(context,role,root,proof,work)?;
    (one && rank == ordinal).then_some(proof.position)
}
