//! Packed routing primitives for the grouped-catalog research prototype.
//! This crate does not yet implement the complete authenticated archive.

mod archive;
mod bits;
mod catalog;
mod groups;
mod rank;
mod routes;
mod select;
mod values;

pub use rank::{BuildError, BuildStats, RankKind, RankLayout, RankPlane};
pub use archive::{ArchiveCatalogWork, ArchiveError, CatalogArchive, CatalogLookup, online_cutoff};
pub use catalog::{CatalogBuildWork, CatalogEntry, CatalogError, CatalogProof, CatalogProofWork,
                  CatalogStep, CompactCatalog, GeneratedCatalogProof, catalog_branch_hash,
                  catalog_leaf_hash, empty_catalog_hash, verify_catalog};
pub use groups::{GroupLocation, GroupMembers, GroupRef, GroupSummary, GroupWork, GroupedRoutingArchive};
pub use routes::{DecodedPosition, RoutedRank, RoutingArchive, RoutingWork};
pub use select::{SelectError, SelectIndex, SelectKind, SelectLayout};
pub use values::{CatalogKey, CommittedValue, DigestBytes, HashedGroupArchive, SourceRecord, ValueHashWork, record_digest};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod catalog_tests;
