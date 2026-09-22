//! Persistent experimental logs; the hash format and detached verifier are
//! imported unchanged from the earlier radix experiment.
mod archive;
mod manager;
mod profile;
mod program;
mod query;

pub use ats_delayed_radix_experiment::{CAPACITY, ConsistencyProof, InclusionProof, PathStep, Result, Summary, Verifier};
pub use archive::Archive;
pub use manager::Belt;
pub use profile::Profile;
pub use program::Program;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
