use crate::{ArchiveLayout, BuildError, CatalogBuilder, CatalogBuildWork, CatalogEntry, CatalogError, CatalogKey,
            CompactCatalog, GeneratedCatalogProof, GroupRef, HashedGroupArchive, SourceRecord};
use crate::object_arena::ObjectArena;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveError {
    Routing(BuildError),
    Catalog(CatalogError),
}

impl From<BuildError> for ArchiveError {
    fn from(error: BuildError) -> Self { Self::Routing(error) }
}

impl From<CatalogError> for ArchiveError {
    fn from(error: CatalogError) -> Self { Self::Catalog(error) }
}

pub fn online_cutoff(end: usize) -> usize {
    if end == 0 { return 1; }
    let height = usize::BITS - end.leading_zeros();
    let divisor = 1 + (height + 1).ilog2();
    (height / divisor).max(1) as usize
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArchiveCatalogWork {
    pub catalogs: usize,
    pub transferred_entries: usize,
    pub build_body_steps: usize,
    pub build: CatalogBuildWork,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogLookup {
    pub generated: GeneratedCatalogProof,
    pub group: Option<GroupRef>,
    pub routing_jumps: usize,
}

/// Historical catalog roots and native proofs. Construction is synchronous.
/// This component has no signed checkpoints, chronology proof or semantic auditor.
#[derive(Clone, Debug, Default)]
pub struct CatalogArchive {
    pub(crate) values: HashedGroupArchive,
    pub(crate) catalogs: Vec<ObjectArena<CompactCatalog>>,
    pub(crate) fixed_cutoff: Option<usize>,
    pub(crate) work: ArchiveCatalogWork,
}

impl CatalogArchive {
    pub fn new() -> Self { Self::default() }

    pub fn with_layout(layout: ArchiveLayout) -> Self {
        let mut archive = Self::default();
        archive.values.groups.routing = crate::RoutingArchive::with_layout(layout);
        archive
    }

    pub fn layout(&self) -> ArchiveLayout { self.values.groups.routing.layout() }

    pub(crate) fn cutoff_for(&self, end: usize) -> usize {
        self.fixed_cutoff.unwrap_or_else(|| self.layout().cutoff(end))
    }

    /// A fixed threshold is useful for exact representation comparisons.
    /// The default constructor uses the growing online threshold.
    pub fn with_cutoff(cutoff: usize) -> Result<Self, CatalogError> {
        if cutoff == 0 { return Err(CatalogError::ZeroCutoff); }
        Ok(Self { fixed_cutoff: Some(cutoff), ..Self::default() })
    }

    pub fn len(&self) -> usize { self.values.len() }
    pub fn is_empty(&self) -> bool { self.values.is_empty() }
    pub fn values(&self) -> &HashedGroupArchive { &self.values }
    pub fn work(&self) -> ArchiveCatalogWork { self.work }
    pub fn catalog(&self, height: u32, interval: usize) -> Option<&CompactCatalog> {
        self.catalogs.get(height as usize)?.get(interval)
    }

    pub fn retained_catalog_nodes(&self) -> usize {
        self.catalogs.iter().flat_map(ObjectArena::iter).map(CompactCatalog::retained_nodes).sum()
    }

    pub fn catalog_heap_bytes(&self) -> usize {
        self.catalogs.capacity() * std::mem::size_of::<ObjectArena<CompactCatalog>>()
            + self.catalogs.iter().map(|plane| plane.allocated_heap_bytes()
                + plane.iter().map(CompactCatalog::allocated_heap_bytes).sum::<usize>()).sum::<usize>()
    }

    pub fn append(&mut self, record: SourceRecord) -> Result<(), ArchiveError> {
        let closed = self.values.append_collect(record)?;
        let cutoff = self.cutoff_for(self.values.len());
        for run in closed {
            self.work.transferred_entries += run.entries.len();
            let mut builder = CatalogBuilder::new(run.entries, cutoff)?;
            builder.advance(usize::MAX)?;
            self.work.build_body_steps += builder.steps();
            let catalog = builder.finish()?;
            let counts = catalog.work();
            self.work.build.planned_nodes += counts.planned_nodes;
            self.work.build.entries_checked += counts.entries_checked;
            self.work.build.leaf_hashes += counts.leaf_hashes;
            self.work.build.branch_hashes += counts.branch_hashes;
            self.work.build.empty_hashes += counts.empty_hashes;
            self.work.catalogs += 1;
            self.catalogs.resize_with(self.catalogs.len().max(run.height as usize + 1), ObjectArena::default);
            let plane = &mut self.catalogs[run.height as usize];
            assert_eq!(plane.len(), run.interval);
            plane.push(catalog);
        }
        Ok(())
    }

    pub fn prove(&self, height: u32, interval: usize, key: &CatalogKey) -> Result<CatalogLookup, CatalogError> {
        let catalog = self.catalog(height, interval).ok_or(CatalogError::UnknownInterval)?;
        let mut recovered = Vec::new();
        let mut routing_jumps = 0;
        let generated = catalog.prove(key, |rank| {
            let located = self.values.groups().locate_group(height, interval, rank)?;
            routing_jumps += located.jumps as usize;
            recovered.push((rank, located.reference));
            Some(CatalogEntry {
                key: self.values.record(located.summary.first)?.key,
                value: self.values.value(located.reference)?,
            })
        })?;
        let group = if generated.proof.answer(key).is_some() {
            let rank = generated.terminal_rank.expect("nonempty catalog");
            let first = recovered.first().expect("reconstructed cut").0;
            let (saved_rank, reference) = recovered[rank - first];
            assert_eq!(saved_rank, rank);
            Some(reference)
        } else { None };
        Ok(CatalogLookup { generated, group, routing_jumps })
    }
}
