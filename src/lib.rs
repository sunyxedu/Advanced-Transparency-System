//! Research implementations of authenticated logs and dictionaries.
//!
//! Verifiers take caller-pinned checkpoints and never access server state.
//! See `docs/PROTOCOL.md` for the precise trust model and cost accounting.
#![forbid(unsafe_code)]

pub mod dictionary;
pub mod hash;
pub mod log;
mod trie;

#[cfg(feature = "algebraic")]
pub mod algebraic;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn ensure(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error(message))
    }
}
