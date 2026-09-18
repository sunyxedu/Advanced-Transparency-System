//! Research implementation, not a production log protocol.
mod archive;
mod calendar;
mod hash;
mod manager;
mod program;
mod proof;

pub use archive::Archive;
pub use hash::Summary;
pub use manager::Belt;
pub use program::Program;
pub use proof::{ConsistencyProof, InclusionProof, PathStep, Verifier};

pub type Result<T> = std::result::Result<T, &'static str>;
pub const CAPACITY: u64 = u64::MAX / 8 - 1;
pub(crate) fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message) }
}

#[cfg(test)]
mod tests;
