//! Experimental binary calendar addresses. The hash archive is a separate
//! implementation layer; imported commitments and detached verification are
//! unchanged from the frozen prefix-size experiment.
#[path="../../../prefix_sizes/native/src/hash.rs"]
mod hash;
#[path="../../../prefix_sizes/native/src/proof.rs"]
mod proof;
mod geometry;
mod rank;
mod meta;
mod blueprint;
mod archive;
mod query;

pub use hash::Summary;
pub use proof::{ConsistencyProof, InclusionProof, PathStep, Verifier};
pub use geometry::{RangeState, Select, range_mask, events, range_at, first_changed};
pub use rank::RankBits;
pub use blueprint::Blueprint;
pub use archive::Archive;

pub const CAPACITY: u64 = u64::MAX/8-1;
pub type Result<T> = std::result::Result<T,&'static str>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode { Flat, Nested, Nested8, Buffered }
impl Mode {
    pub fn name(self) -> &'static str {
        match self { Self::Flat=>"flat",Self::Nested=>"nested",Self::Nested8=>"nested8",Self::Buffered=>"buffered" }
    }
}
pub(crate) fn require(ok:bool,message:&'static str) -> Result<()> { if ok { Ok(()) } else { Err(message) } }

#[cfg(test)]
mod blueprint_tests;
#[cfg(test)]
mod archive_tests;
