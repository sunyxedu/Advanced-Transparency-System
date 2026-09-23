//! Packed routing primitives for the grouped-catalog research prototype.
//! This crate does not yet implement the complete authenticated archive.

mod bits;
mod rank;

pub use rank::{BuildError, BuildStats, RankKind, RankLayout, RankPlane};

#[cfg(test)]
mod tests;
