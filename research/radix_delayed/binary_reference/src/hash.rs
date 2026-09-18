use crate::{Result, require};
use sha2::Digest;
use std::fmt::Debug;

pub trait Algorithm: Clone + Copy + Default + Debug + Eq {
    type Output: Clone + Copy + Debug + Eq + AsRef<[u8]>;
    const BYTES: usize;
    fn hash(parts: &[&[u8]]) -> Self::Output;
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Sha384;
impl Algorithm for Sha384 {
    type Output = [u8; 48];
    const BYTES: usize = 48;
    fn hash(parts: &[&[u8]]) -> Self::Output {
        let mut h = sha2::Sha384::new();
        for part in parts {
            h.update(part);
        }
        h.finalize().into()
    }
}
/// Classical-profile comparator only; it is not claimed to have 128-bit generic
/// quantum collision resistance. Padding this digest would not change that.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Sha256;
impl Algorithm for Sha256 {
    type Output = [u8; 32];
    const BYTES: usize = 32;
    fn hash(parts: &[&[u8]]) -> Self::Output {
        let mut h = sha2::Sha256::new();
        for part in parts {
            h.update(part);
        }
        h.finalize().into()
    }
}
const DOMAIN: &[u8] = b"ATS-SIZED-PERSISTENT-BELT-V0\0";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary<A: Algorithm> {
    pub size: u64,
    pub digest: A::Output,
}
impl<A: Algorithm> Summary<A> {
    pub fn empty(context: &[u8; 32]) -> Self {
        Self {
            size: 0,
            digest: A::hash(&[DOMAIN, context, &[2]]),
        }
    }
    pub fn leaf(context: &[u8; 32], record: &[u8]) -> Self {
        Self {
            size: 1,
            digest: A::hash(&[
                DOMAIN,
                context,
                &[0],
                &(record.len() as u64).to_be_bytes(),
                record,
            ]),
        }
    }
    pub fn join(context: &[u8; 32], left: Self, right: Self) -> Result<Self> {
        require(left.size > 0 && right.size > 0, "empty child")?;
        let size = left
            .size
            .checked_add(right.size)
            .ok_or("subtree size overflow")?;
        Ok(Self {
            size,
            digest: A::hash(&[
                DOMAIN,
                context,
                &[1],
                &left.size.to_be_bytes(),
                &right.size.to_be_bytes(),
                left.digest.as_ref(),
                right.digest.as_ref(),
            ]),
        })
    }
}
