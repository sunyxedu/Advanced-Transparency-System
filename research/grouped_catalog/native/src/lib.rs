//! Packed routing primitives for the grouped-catalog research prototype.
//! This crate does not yet implement the complete authenticated archive.

mod bits;
mod rank;
mod routes;

pub use rank::{BuildError, BuildStats, RankKind, RankLayout, RankPlane};
pub use routes::{DecodedPosition, RoutingArchive, RoutingWork};

#[cfg(test)]
mod tests;
