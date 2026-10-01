//! Packed routing primitives for the grouped-catalog research prototype.
//! This crate does not yet implement the complete authenticated archive.

mod archive;
mod arena;
mod bits;
mod catalog;
mod certification;
mod chronicle;
mod geometry;
mod full_catalog;
mod groups;
mod layout;
mod materialized;
mod object_arena;
mod projection;
mod rank;
mod replay;
mod route_build;
mod routes;
mod select;
mod source;
mod values;

pub use rank::{BuildError, BuildStats, RankAppendStage, RankAppendWork, RankKind, RankLayout, RankPlane};
pub use arena::WordArenaWork;
pub use object_arena::ObjectArenaWork;
pub use layout::ArchiveLayout;
pub use materialized::{MaterializedArchive, MaterializedMemory, MaterializedWork};
pub use archive::{ArchiveCatalogWork, ArchiveError, CatalogArchive, CatalogLookup, online_cutoff};
pub use catalog::{CatalogBuilder, CatalogBuildWork, CatalogEntry, CatalogError, CatalogProof, CatalogProofWork,
                  CatalogStep, CompactCatalog, GeneratedCatalogProof, catalog_branch_hash,
                  catalog_leaf_hash, empty_catalog_hash, verify_catalog};
pub use chronicle::{Checkpoint, ChronicleArchive, ChronicleBody, ChronicleError, ChronicleExtension,
                    ChronicleOpening, ChronicleStep, GeneratedHistoryProof, HistoryProof, HistoryWork,
                    IntervalHistory, IntervalProof, LogContext, PositionedRecord, checkpoint_digest,
                    chronicle_hash, verify_checkpoint_vector, verify_extension, verify_history, verify_interval};
pub use chronicle::pipeline::{IntervalWork, SetupWork};
pub use chronicle::pipeline::scheduled::{AppendWork, ScheduledArchive, ScheduledMemory, SchedulerWork};
pub use replay::{ReplayAppendWork, ReplayMemory, ReplayWork, RootReplay};
pub use projection::{MappingError, ProjectionAppendWork, ProjectionArchive, ProjectionCheckpoint, ProjectionExtensionProof,
    ProjectionContext, ProjectionError, ProjectionHistoryProof, ProjectionMapper, ProjectionReplay,
    RawRecordResult, projection_key, source_leaf_digest, verify_projection_extension, verify_projection_history};
pub use source::{GeneratedSourceProof, SourceAppendWork, SourceArchive, SourceCheckpoint,
    SourceError, SourceProofWork, verify_source_consistency, verify_source_inclusion};
pub use certification::{CertificateWork, CertificationError, CertifiedProjection, ReplayAttestation,
    ReplayCertificate, ReplayPolicy, ReplayPublicKey, ReplaySigningKey, ReplaySigningSession,
    REPLAY_PUBLIC_KEY_BYTES, REPLAY_SIGNATURE_BYTES, sign_native_source};
pub use groups::{GroupLocation, GroupMembers, GroupRef, GroupSummary, GroupWork, GroupedRoutingArchive};
pub use geometry::{ExtensionPlan, GeometryError, Interval, canonical_range, extension_plan,
                   pending_prefix, ready_cover, ready_range};
pub use routes::{DecodedPosition, RoutedRank, RoutingArchive, RoutingWork};
pub use select::{SelectBuilder, SelectBuildStage, SelectBuildWork, SelectError, SelectIndex, SelectKind, SelectLayout};
pub use values::{CatalogKey, CommittedValue, DigestBytes, HashedGroupArchive, SourceRecord, ValueHashWork, record_digest};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod catalog_tests;

#[cfg(test)]
mod chronicle_tests;

#[cfg(test)]
mod rank_append_tests;

#[cfg(test)]
mod select_builder_tests;
