//! Baseline: append-only audit of a sparse Merkle prefix tree (the SEEMless / AKD / Parakeet style),
//! counted exactly on a path-compressed binary trie over SHA-256 key hashes, 32-byte digests.
use sha2::{Digest, Sha256};
pub fn key(label: &[u8]) -> u64 { let h: [u8; 32] = Sha256::digest(label).into(); u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]) }
fn split(v: &[u64], bit: u32) -> usize { v.partition_point(|x| (x >> bit) & 1 == 0) }
/// number of unchanged subtree digests an auditor needs to recompute the old and the new root
pub fn append_siblings(old: &[u64], new: &[u64], bit: i32) -> usize {
    if new.is_empty() { return if old.is_empty() { 0 } else { 1 }; }
    if old.is_empty() || bit < 0 { return 0; }
    let (a, b) = (split(old, bit as u32), split(new, bit as u32));
    append_siblings(&old[..a], &new[..b], bit - 1) + append_siblings(&old[a..], &new[b..], bit - 1)
}
/// number of sibling digests on the (compressed) path of one key
pub fn path_siblings(set: &[u64], k: u64, bit: i32) -> usize {
    if set.len() <= 1 || bit < 0 { return 0; }
    let a = split(set, bit as u32);
    let (mine, other) = if (k >> bit) & 1 == 0 { (&set[..a], &set[a..]) } else { (&set[a..], &set[..a]) };
    (if other.is_empty() { 0 } else { 1 }) + path_siblings(mine, k, bit - 1)
}
pub fn audit_bytes(sib: usize, k: usize) -> usize { 32 * sib + 64 * k }
/// time to hash `n` two-to-one nodes, in seconds
pub fn hash_time(n: usize) -> f64 {
    let t = std::time::Instant::now(); let mut h = [7u8; 32];
    for i in 0..n { let mut s = Sha256::new(); s.update(h); s.update((i as u64).to_le_bytes()); s.update([0u8; 24]); h = s.finalize().into(); }
    std::hint::black_box(h); t.elapsed().as_secs_f64()
}
