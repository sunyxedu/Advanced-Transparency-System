use crate::{CAPACITY, Mode, Result, require};
use sha2::{Digest, Sha384};

const DOMAIN: &[u8] = b"ATS-SIZED-PERSISTENT-BELT-V0\0";

/// Both fields constitute the commitment. A branch digest alone does not
/// authenticate its last child's size; its total and the other splits do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary { pub size: u64, pub digest: [u8; 48] }
impl Summary {
    fn prefix(context: &[u8; 32], tag: u8) -> Sha384 {
        let mut h = Sha384::new();
        h.update(DOMAIN); h.update(context); h.update([tag]); h
    }
    pub fn empty(context: &[u8; 32]) -> Self {
        Self { size: 0, digest: Self::prefix(context,2).finalize().into() }
    }
    pub fn leaf(context: &[u8; 32], record: &[u8]) -> Self {
        let mut h = Self::prefix(context,0);
        h.update((record.len() as u64).to_be_bytes()); h.update(record);
        Self { size: 1, digest: h.finalize().into() }
    }
    pub fn join(children: &[Self]) -> Result<Self> {
        require((2..=4).contains(&children.len()),"branch arity")?;
        let mut size = 0u64;
        for child in children {
            require(child.size > 0,"empty child")?;
            size = size.checked_add(child.size).ok_or("subtree size overflow")?;
        }
        require(size <= CAPACITY,"subtree capacity")?;
        let mut h = Sha384::new();
        h.update([0x10+children.len() as u8]);
        for child in &children[..children.len()-1] { h.update(child.size.to_be_bytes()); }
        for child in children { h.update(child.digest); }
        Ok(Self { size, digest: h.finalize().into() })
    }
    pub fn wrap(self, context: &[u8; 32], radix: usize, levels: usize, mode: Mode) -> Result<Self> {
        require((2..=4).contains(&radix) && levels <= 20,"checkpoint configuration")?;
        require(self.size <= CAPACITY,"checkpoint capacity")?;
        let mut h = Sha384::new();
        h.update(b"\x04ATS2"); h.update(context);
        h.update([radix as u8,levels as u8,mode as u8]);
        h.update(self.size.to_be_bytes()); h.update(self.digest);
        Ok(Self { size: self.size, digest: h.finalize().into() })
    }
    pub fn leaf_compression_blocks(record_bytes: usize) -> usize {
        (DOMAIN.len()+32+1+8+record_bytes+17).div_ceil(128)
    }
}
