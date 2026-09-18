use crate::{Result, require};
use sha2::{Digest, Sha384};

// Preserve the previously screened binary encoding. A distinct tag identifies
// ternary branches; lengths, order, context and every child size are bound.
const DOMAIN: &[u8] = b"ATS-SIZED-PERSISTENT-BELT-V0\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub size: u64,
    pub digest: [u8; 48],
}

impl Summary {
    fn prefix(context: &[u8; 32], tag: u8) -> Sha384 {
        let mut h = Sha384::new();
        h.update(DOMAIN);
        h.update(context);
        h.update([tag]);
        h
    }

    pub fn empty(context: &[u8; 32]) -> Self {
        Self { size: 0, digest: Self::prefix(context, 2).finalize().into() }
    }

    pub fn leaf(context: &[u8; 32], record: &[u8]) -> Self {
        let mut h = Self::prefix(context, 0);
        h.update((record.len() as u64).to_be_bytes());
        h.update(record);
        Self { size: 1, digest: h.finalize().into() }
    }

    pub fn join(context: &[u8; 32], children: &[Self]) -> Result<Self> {
        require(matches!(children.len(), 2 | 3), "branch arity")?;
        let mut size = 0u64;
        let mut h = Self::prefix(context, if children.len() == 2 { 1 } else { 3 });
        for child in children {
            require(child.size > 0, "empty child")?;
            size = size.checked_add(child.size).ok_or("subtree size overflow")?;
            h.update(child.size.to_be_bytes());
        }
        for child in children { h.update(child.digest); }
        Ok(Self { size, digest: h.finalize().into() })
    }
}
