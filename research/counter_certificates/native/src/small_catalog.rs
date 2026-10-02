//! Exact small-catalog openings for shared chronology. Roots require independent
//! full semantic auditing; syntax checks do not establish source completeness.
//! This component does not construct or schedule a complete log archive.
use sha2::{Digest, Sha256};
use crate::{Group, Hash, Interval, Occurrence, SharedContext, SharedLabel, SharedStep,
    shared_branch, summarize_group, verify_shared_path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmallCatalogContext { chronology: SharedContext, max_keys: u8 }
impl SmallCatalogContext {
    /// The supplied log context must bind any enclosing archive's other profile
    /// choices. This component binds its own exact limit and shared-root syntax.
    pub fn new(log_context: Hash, max_keys: u8) -> Option<Self> {
        if !(2..=4).contains(&max_keys) { return None; }
        let mut hash = Sha256::new(); hash.update(b"ats-small/catalog-profile/v1\0");
        hash.update(log_context); hash.update([max_keys]);
        Some(Self { chronology: SharedContext::new(hash.finalize().into()), max_keys })
    }
    pub fn chronology(self) -> SharedContext { self.chronology }
    pub fn max_keys(self) -> u8 { self.max_keys }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmallCatalogEntry { pub key: Hash, pub group: Group, pub last_record: Hash }
impl SmallCatalogEntry {
    pub fn latest(self) -> Occurrence { Occurrence { position: self.group.last, record: self.last_record } }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmallCatalogOpening { pub entries: Vec<SmallCatalogEntry>, pub children: [Hash; 2] }

/// Necessary geometry and canonical ordering only. Truth of all group summaries
/// and last-record payloads follows from independent semantic reconstruction.
pub fn small_catalog_digest(context: SmallCatalogContext, interval: Interval,
    entries: &[SmallCatalogEntry]) -> Option<Hash> {
    let end = interval.end()?;
    if interval.height == 0 || !(2..=usize::from(context.max_keys)).contains(&entries.len()) { return None; }
    let mut total = 0usize;
    for (index, entry) in entries.iter().enumerate() {
        if !interval.contains(entry.group.birth()?)
            || index > 0 && entries[index - 1].key >= entry.key { return None; }
        total = total.checked_add(entry.group.count)?;
    }
    if total != end - interval.start { return None; }
    let mut hash = Sha256::new(); hash.update(b"ats-small/catalog-header/v1\0");
    hash.update(context.chronology.binding());
    for value in [interval.start, interval.height as usize, entries.len()] { hash.update((value as u64).to_be_bytes()); }
    for entry in entries {
        hash.update(entry.key);
        for value in [entry.group.count, entry.group.first, entry.group.last] { hash.update((value as u64).to_be_bytes()); }
        hash.update(entry.group.hash); hash.update(entry.last_record);
    }
    Some(hash.finalize().into())
}

pub fn small_catalog_root(context: SmallCatalogContext, interval: Interval, opening: &SmallCatalogOpening) -> Option<Hash> {
    let header = small_catalog_digest(context, interval, &opening.entries)?;
    shared_branch(context.chronology, interval, SharedLabel::Indexed(header), opening.children)
}

/// Outer None rejects the opening; Some(None) means exact absence under a fully
/// semantically certified interval root. Latest payloads are bound in entries.
pub fn verify_small_catalog(context: SmallCatalogContext, interval: Interval, root: Hash,
    query: &Hash, opening: &SmallCatalogOpening) -> Option<Option<SmallCatalogEntry>> {
    if small_catalog_root(context, interval, opening)? != root { return None; }
    Some(opening.entries.iter().find(|entry| entry.key == *query).copied())
}

pub fn verify_small_history(context: SmallCatalogContext, interval: Interval, root: Hash,
    query: &Hash, occurrences: &[Occurrence], opening: &SmallCatalogOpening) -> bool {
    let Some(entry) = verify_small_catalog(context, interval, root, query, opening) else { return false; };
    match entry {
        None => occurrences.is_empty(),
        Some(entry) => occurrences.last().copied() == Some(entry.latest())
            && summarize_group(&context.chronology.binding(), query, occurrences).ok().and_then(|result| result.0) == Some(entry.group),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmallGroupCertificate { pub birth: SmallCatalogOpening, pub path: Vec<SharedStep> }

/// Authenticates one exact-key group born in a small catalog, including its
/// latest payload. This proves subgroup membership, not ancestor completeness.
pub fn verify_small_group(context: SmallCatalogContext, ancestor: Interval, ancestor_root: Hash,
    key: &Hash, group: Group, proof: &SmallGroupCertificate) -> Option<Occurrence> {
    let birth = group.birth()?;
    let root = small_catalog_root(context, birth, &proof.birth)?;
    let entry = proof.birth.entries.iter().find(|entry| entry.key == *key)?;
    if entry.group != group || verify_shared_path(context.chronology, birth, ancestor, root, &proof.path)? != ancestor_root { return None; }
    Some(entry.latest())
}

pub fn verify_small_group_history(context: SmallCatalogContext, ancestor: Interval, ancestor_root: Hash,
    key: &Hash, occurrences: &[Occurrence], proof: &SmallGroupCertificate) -> Option<Group> {
    let group = summarize_group(&context.chronology.binding(), key, occurrences).ok()?.0?;
    let latest = verify_small_group(context, ancestor, ancestor_root, key, group, proof)?;
    (occurrences.last().copied() == Some(latest)).then_some(group)
}

#[cfg(test)]
#[path = "small_catalog_tests.rs"]
mod tests;
