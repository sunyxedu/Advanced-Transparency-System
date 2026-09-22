//! Experimental persistent logs using size-pair commitments. Every checkpoint
//! authenticates context, configuration, total length and a raw tree digest.
mod archive;
mod hash;
mod manager;
mod profile;
mod program;
mod proof;
mod query;
mod guided;
mod shapes;

pub use archive::Archive;
pub use guided::{GuidedProof, GuidedVerifier};
pub use shapes::{guided_plan, Plan, Work};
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
mod tests;

#[cfg(test)]
mod guided_tests;
