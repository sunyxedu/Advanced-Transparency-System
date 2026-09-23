//! Packed routing primitives for the grouped-catalog research prototype.
//! This crate does not yet implement the complete authenticated archive.

mod bits;
mod groups;
mod rank;
mod routes;
mod select;

pub use rank::{BuildError, BuildStats, RankKind, RankLayout, RankPlane};
pub use groups::{GroupLocation, GroupMembers, GroupRef, GroupSummary, GroupWork, GroupedRoutingArchive};
pub use routes::{DecodedPosition, RoutedRank, RoutingArchive, RoutingWork};
pub use select::{SelectError, SelectIndex, SelectKind, SelectLayout};

#[cfg(test)]
mod tests;
