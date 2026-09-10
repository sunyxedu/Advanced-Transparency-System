use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// Length-framed, domain-separated hashing for the ATS map and records.
pub fn tagged(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"ATS/v2\0");
    h.update((tag.len() as u64).to_be_bytes());
    h.update(tag);
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

pub fn key(key: &[u8]) -> Hash {
    tagged(b"key", &[key])
}

/// RFC 6962 hash of an empty sequence.
pub fn empty_log() -> Hash {
    Sha256::digest([]).into()
}

/// RFC 6962 leaf hash; the input is the canonical record encoding.
pub fn leaf(bytes: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0]);
    h.update(bytes);
    h.finalize().into()
}

pub fn branch(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn hex(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}
