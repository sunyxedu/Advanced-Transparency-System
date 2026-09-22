//! Boundary decoding and a strengthened single-traversal reference.
#[path="../../../guided_prefix/native/src/archive.rs"]
mod archive;
#[path="../../../guided_prefix/native/src/hash.rs"]
mod hash;
#[path="../../../guided_prefix/native/src/manager.rs"]
mod manager;
#[path="../../../guided_prefix/native/src/profile.rs"]
mod profile;
#[path="../../../guided_prefix/native/src/program.rs"]
mod program;
#[path="../../../guided_prefix/native/src/proof.rs"]
mod proof;
#[path="../../../guided_prefix/native/src/query.rs"]
mod query;
mod fused;
mod boundary;

pub use archive::Archive;
pub use fused::FusedProof;
pub use boundary::{BoundaryProof, BoundaryVerifier, GeometryProfile, Ancestor, boundary_lca, Work};
pub use hash::Summary;
pub use manager::Belt;
pub use profile::Profile;
pub use program::Program;
pub use proof::{ConsistencyProof, InclusionProof, PathStep, Verifier};

pub const CAPACITY: u64 = u64::MAX/8-1;
pub type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode { Flat, Nested, Nested8, Buffered }
impl Mode {
    pub fn name(self) -> &'static str {
        match self { Self::Flat => "flat", Self::Nested => "nested", Self::Nested8 => "nested8", Self::Buffered => "buffered" }
    }
}
pub(crate) fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message) }
}

#[cfg(test)]
#[path="../../../guided_prefix/native/src/tests.rs"]
mod baseline_tests;

#[cfg(test)]
mod tests;
