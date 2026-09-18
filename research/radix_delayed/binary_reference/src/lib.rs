//! Preserved SHA-384 binary MMB reference; see ../README.md.
mod hash;
mod manager;
mod proof;
pub use hash::{Algorithm,Sha256,Sha384,Summary};
pub use manager::Belt;
pub use proof::{ConsistencyProof,InclusionProof,Verifier};
pub type Result<T> = std::result::Result<T, &'static str>;
pub(crate) fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(message) }
}
