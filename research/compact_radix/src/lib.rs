//! Mountain-only storage comparison. No new primitive or novelty claim.
mod archive;
#[path = "../../radix_delayed/native/src/calendar.rs"]
mod calendar;
mod manager;
mod program;
mod query;
mod view;

pub use archive::CompactArchive;
pub use manager::Belt;
pub use program::Program;
pub use query::{CanonicalVerifier, DigestProof};
pub use ats_delayed_radix_experiment::{CAPACITY, ConsistencyProof, InclusionProof, PathStep, Summary, Verifier};
pub type Result<T> = std::result::Result<T, &'static str>;
pub(crate) fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message) }
}

#[cfg(test)]
mod tests;
