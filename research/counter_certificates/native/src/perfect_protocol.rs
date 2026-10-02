//! Direct perfect-slot digest-event query relation. Checkpoints must already be
//! source-authenticated and fully semantically audited. No producer, sampler,
//! retry scheduler, raw mapping or certification is supplied by this module.
use sha2::{Digest, Sha256};
use crate::{BatchProof, Checkpoint, Event, Group, Hash, Interval, Occurrence,
    SharedContext, SharedExtensionProof, SharedLabel, SharedSourceProof, SharedStep,
    SmallCatalogContext, SmallCatalogEntry, SmallCatalogOpening, PerfectSlotRoot, PerfectSlotOpening,
    cover, shared_branch, shared_leaf, singleton_group, small_catalog_root,
    summarize_group, verify_shared_extension, verify_shared_path, verify_shared_source,
    verify_perfect_slot, verify_perfect_slot_collision};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectContext { small: SmallCatalogContext }
impl PerfectContext {
    pub fn new(log_context: Hash, max_keys: u8) -> Option<Self> {
        let mut h = Sha256::new(); h.update(b"ats-perfect/archive-profile/v1\0");
        h.update(log_context); h.update(256u16.to_be_bytes());
        Some(Self { small: SmallCatalogContext::new(h.finalize().into(), max_keys)? })
    }
    pub fn small(self) -> SmallCatalogContext { self.small }
    pub fn chronology(self) -> SharedContext { self.small.chronology() }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectHeader { pub slots: PerfectSlotRoot, pub births: usize, pub batch: Hash }
/// Produced only after validating the header and hashing its exact slot root.
/// Keeping these fields private prevents unrelated prehashed-slot injection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PerfectHeaderDigest { binding: Hash, interval: Interval, slots: Hash, births: usize, batch: Hash }
impl PerfectHeaderDigest {
    pub(crate) fn finish(self) -> Hash {
        let mut h = Sha256::new(); h.update(b"ats-perfect/header/v1\0"); h.update(self.binding);
        for value in [self.interval.start, self.interval.height as usize] { h.update((value as u64).to_be_bytes()); }
        h.update(self.slots); h.update((self.births as u64).to_be_bytes()); h.update(self.batch); h.finalize().into()
    }
}
impl PerfectHeader {
    pub fn valid(self, context: PerfectContext, interval: Interval) -> bool {
        let Some(end) = interval.end() else { return false; };
        let size = end - interval.start;
        interval.height > 1 && self.slots.valid() && self.slots.distinct > usize::from(context.small.max_keys())
            && self.slots.distinct <= size && self.births <= self.slots.distinct.min(size / 2)
            && (self.births != 0 || self.batch == [0; 32]) && self.slots.source_count() == Some(size)
    }
    pub fn hash(self, context: PerfectContext, interval: Interval) -> Option<Hash> {
        Some(self.begin_hash(context, interval)?.finish())
    }
    pub(crate) fn begin_hash(self, context: PerfectContext, interval: Interval) -> Option<PerfectHeaderDigest> {
        if !self.valid(context, interval) { return None; }
        let binding = context.chronology().binding();
        Some(PerfectHeaderDigest { binding, interval, slots: self.slots.commitment(&binding)?, births: self.births, batch: self.batch })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerfectLargeOpening { pub header: PerfectHeader, pub children: [Hash; 2] }
pub(crate) fn large_root(context: PerfectContext, interval: Interval, opening: PerfectLargeOpening) -> Option<Hash> {
    if !opening.header.valid(context, interval) { return None; }
    shared_branch(context.chronology(), interval, SharedLabel::Indexed(opening.header.hash(context, interval)?), opening.children)
}
pub(crate) fn pair_root(context: PerfectContext, interval: Interval, events: [Event; 2]) -> Option<Hash> {
    if interval.height != 1 || events[0].key == events[1].key { return None; }
    interval.end()?;
    shared_branch(context.chronology(), interval, SharedLabel::Indexed([0; 32]),
        [shared_leaf(context.chronology(), interval.start, events[0])?, shared_leaf(context.chronology(), interval.start + 1, events[1])?])
}
pub(crate) fn perfect_batch_leaf(context: PerfectContext, interval: Interval, entry: SmallCatalogEntry) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-perfect/batch-leaf/v1\0"); h.update(context.chronology().binding());
    for value in [interval.start, interval.height as usize, entry.group.count, entry.group.first, entry.group.last] { h.update((value as u64).to_be_bytes()); }
    h.update(entry.key); h.update(entry.group.hash); h.update(entry.last_record); h.finalize().into()
}
pub(crate) fn perfect_batch_branch(context: PerfectContext, interval: Interval, children: [Hash; 2]) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-perfect/batch-branch/v1\0"); h.update(context.chronology().binding());
    h.update((interval.start as u64).to_be_bytes()); h.update((interval.height as u64).to_be_bytes());
    h.update(children[0]); h.update(children[1]); h.finalize().into()
}
pub fn verify_perfect_batch(context: PerfectContext, interval: Interval, count: usize, root: Hash,
    entry: SmallCatalogEntry, proof: &BatchProof) -> bool {
    if count == 0 || proof.index >= count || entry.group.birth() != Some(interval) { return false; }
    let (mut lo, mut hi) = (0, count); let mut directions = Vec::new();
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if proof.index < mid { directions.push(false); hi = mid; } else { directions.push(true); lo = mid; }
    }
    if directions.len() != proof.siblings.len() { return false; }
    let mut value = perfect_batch_leaf(context, interval, entry);
    for (&right, &sibling) in directions.iter().rev().zip(&proof.siblings) {
        value = perfect_batch_branch(context, interval, if right { [sibling, value] } else { [value, sibling] });
    }
    value == root
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerfectTailProof { pub record: Hash, pub path: Vec<SharedStep> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PerfectBirth {
    Leaf,
    Dense { children: [Hash; 2], last_path: Vec<SharedStep> },
    Small(SmallCatalogOpening),
    Large { opening: PerfectLargeOpening, batch: BatchProof },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PerfectGroupCertificate {
    Local(BatchProof),
    Remote { birth: PerfectBirth, path: Vec<SharedStep> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerfectClaim { pub group: Group, pub last_record: Hash, pub certificate: PerfectGroupCertificate }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerfectOccupant { pub position: usize, pub event: Event, pub path: Vec<SharedStep>, pub slot: PerfectSlotOpening }

fn dense(group: Group, interval: Interval) -> Option<()> {
    let end = interval.end()?;
    (group.count == end - interval.start && group.first == interval.start && group.last == end - 1).then_some(())
}
fn verify_tail(context: PerfectContext, interval: Interval, root: Hash, key: &Hash, record: Hash, path: &[SharedStep]) -> Option<Occurrence> {
    let position = interval.end()?.checked_sub(1)?;
    let leaf = shared_leaf(context.chronology(), position, Event { key: *key, record })?;
    (verify_shared_path(context.chronology(), Interval { start: position, height: 0 }, interval, leaf, path)? == root)
        .then_some(Occurrence { position, record })
}
fn verify_claim(context: PerfectContext, interval: Interval, root: Hash, header: PerfectHeader,
    key: &Hash, claim: &PerfectClaim) -> Option<Occurrence> {
    let group = claim.group; let birth = group.birth()?;
    if !interval.contains(birth) { return None; }
    let entry = SmallCatalogEntry { key: *key, group, last_record: claim.last_record };
    match &claim.certificate {
        PerfectGroupCertificate::Local(proof) => {
            if birth != interval || !verify_perfect_batch(context, birth, header.births, header.batch, entry, proof) { return None; }
        }
        PerfectGroupCertificate::Remote { birth: witness, path } => {
            if birth == interval { return None; }
            let born_root = match witness {
                PerfectBirth::Leaf if birth.height == 0 => {
                    if singleton_group(&context.chronology().binding(), key, entry.latest()).ok()? != group { return None; }
                    group.hash
                }
                PerfectBirth::Dense { children, last_path } if birth.height > 0 => {
                    dense(group, birth)?;
                    if shared_branch(context.chronology(), birth, SharedLabel::SingleKey(*key), *children)? != group.hash { return None; }
                    verify_tail(context, birth, group.hash, key, claim.last_record, last_path)?;
                    group.hash
                }
                PerfectBirth::Small(opening) if birth.height > 1 => {
                    let root = small_catalog_root(context.small, birth, opening)?;
                    if !opening.entries.contains(&entry) { return None; }
                    root
                }
                PerfectBirth::Large { opening, batch } => {
                    let root = large_root(context, birth, *opening)?;
                    if !verify_perfect_batch(context, birth, opening.header.births, opening.header.batch, entry, batch) { return None; }
                    root
                }
                _ => return None,
            };
            if verify_shared_path(context.chronology(), birth, interval, born_root, path)? != root { return None; }
        }
    }
    Some(entry.latest())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PerfectQueryProof {
    Leaf(Event),
    Pair([Event; 2]),
    Dense { key: Hash, children: [Hash; 2], occurrences: Option<Vec<Occurrence>>, latest: Option<PerfectTailProof> },
    Small { opening: SmallCatalogOpening, occurrences: Option<Vec<Occurrence>> },
    Zero { opening: PerfectLargeOpening, slot: PerfectSlotOpening },
    Collision { opening: PerfectLargeOpening, slot: PerfectSlotOpening, occupant: PerfectOccupant },
    Group { opening: PerfectLargeOpening, slot: PerfectSlotOpening, claim: PerfectClaim, occurrences: Option<Vec<Occurrence>> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerfectHistoryProof { pub roots: Vec<PerfectQueryProof> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerfectSummaryProof { pub roots: Vec<PerfectQueryProof> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectAnswer { pub count: usize, pub latest: Option<Occurrence> }
impl PerfectAnswer {
    fn include(&mut self, other: Self) -> Option<()> {
        if other.count == 0 { return other.latest.is_none().then_some(()); }
        let last = other.latest?;
        if self.latest.is_some_and(|before| before.position >= last.position) { return None; }
        self.count = self.count.checked_add(other.count)?; self.latest = Some(last); Some(())
    }
}
fn history_matches(context: PerfectContext, key: &Hash, entry: SmallCatalogEntry, occurrences: &[Occurrence]) -> bool {
    occurrences.len() == entry.group.count && occurrences.last().copied() == Some(entry.latest())
        && summarize_group(&context.chronology().binding(), key, occurrences).ok().and_then(|value| value.0) == Some(entry.group)
}
fn verify_node(context: PerfectContext, interval: Interval, key: &Hash, proof: &PerfectQueryProof,
    history: bool, output: &mut Vec<Occurrence>) -> Option<(Hash, PerfectAnswer)> {
    let end = interval.end()?;
    let mut answer = PerfectAnswer::default();
    let root = match proof {
        PerfectQueryProof::Leaf(event) if interval.height == 0 => {
            if event.key == *key {
                let value = Occurrence { position: interval.start, record: event.record };
                answer = PerfectAnswer { count: 1, latest: Some(value) }; if history { output.push(value); }
            }
            shared_leaf(context.chronology(), interval.start, *event)?
        }
        PerfectQueryProof::Pair(events) => {
            let root = pair_root(context, interval, *events)?;
            for (offset, event) in events.iter().enumerate() {
                if event.key == *key {
                    let value = Occurrence { position: interval.start + offset, record: event.record };
                    answer.include(PerfectAnswer { count: 1, latest: Some(value) })?; if history { output.push(value); }
                }
            }
            root
        }
        PerfectQueryProof::Dense { key: sole, children, occurrences, latest } => {
            let root = shared_branch(context.chronology(), interval, SharedLabel::SingleKey(*sole), *children)?;
            if sole != key {
                if occurrences.is_some() || latest.is_some() { return None; }
            } else {
                let last = if history {
                    if latest.is_some() { return None; }
                    let values = occurrences.as_ref()?;
                    if values.len() != end - interval.start { return None; }
                    let group = summarize_group(&context.chronology().binding(), key, values).ok()?.0?;
                    dense(group, interval)?; if group.hash != root { return None; }
                    output.extend_from_slice(values); *values.last()?
                } else {
                    if occurrences.is_some() { return None; }
                    let last = latest.as_ref()?;
                    verify_tail(context, interval, root, key, last.record, &last.path)?
                };
                answer = PerfectAnswer { count: end - interval.start, latest: Some(last) };
            }
            root
        }
        PerfectQueryProof::Small { opening, occurrences } if interval.height > 1 => {
            let root = small_catalog_root(context.small, interval, opening)?;
            let entry = opening.entries.iter().find(|entry| entry.key == *key).copied();
            if history {
                let values = occurrences.as_ref()?;
                if entry.map_or(!values.is_empty(), |entry| !history_matches(context, key, entry, values)) { return None; }
                output.extend_from_slice(values);
            } else if occurrences.is_some() { return None; }
            if let Some(entry) = entry { answer = PerfectAnswer { count: entry.group.count, latest: Some(entry.latest()) }; }
            root
        }
        PerfectQueryProof::Zero { opening, slot } => {
            let root = large_root(context, interval, *opening)?;
            if verify_perfect_slot(opening.header.slots, key, slot)?.count != 0 { return None; }
            root
        }
        PerfectQueryProof::Collision { opening, slot, occupant } => {
            let root = large_root(context, interval, *opening)?;
            let leaf_interval = Interval { start: occupant.position, height: 0 };
            if !interval.contains(leaf_interval) || !verify_perfect_slot_collision(opening.header.slots, key, slot,
                &occupant.event.key, &occupant.slot) { return None; }
            let leaf = shared_leaf(context.chronology(), occupant.position, occupant.event)?;
            if verify_shared_path(context.chronology(), leaf_interval, interval, leaf, &occupant.path)? != root { return None; }
            root
        }
        PerfectQueryProof::Group { opening, slot, claim, occurrences } => {
            let root = large_root(context, interval, *opening)?;
            let count = verify_perfect_slot(opening.header.slots, key, slot)?.count;
            if count == 0 || count != claim.group.count { return None; }
            let last = verify_claim(context, interval, root, opening.header, key, claim)?;
            if history {
                let values = occurrences.as_ref()?;
                if !history_matches(context, key, SmallCatalogEntry { key: *key, group: claim.group, last_record: claim.last_record }, values) { return None; }
                output.extend_from_slice(values);
            } else if occurrences.is_some() { return None; }
            answer = PerfectAnswer { count: claim.group.count, latest: Some(last) }; root
        }
        _ => return None,
    };
    if answer.count > end - interval.start || answer.latest.is_some_and(|last| last.position < interval.start || last.position >= end) { return None; }
    Some((root, answer))
}
pub(crate) fn verify_roots_for(context: PerfectContext, cp: Checkpoint, intervals: &[Interval], key: &Hash,
    proof: &[PerfectQueryProof], history: bool) -> Option<(PerfectAnswer, Vec<Occurrence>)> {
    if intervals.len() != proof.len() { return None; }
    let mut roots = Vec::new(); let mut output = Vec::new(); let mut answer = PerfectAnswer::default();
    for (&interval, proof) in intervals.iter().zip(proof) {
        let (root, part) = verify_node(context, interval, key, proof, history, &mut output)?;
        roots.push(root); answer.include(part)?;
    }
    if crate::protocol::checkpoint_for_cover(&context.chronology().binding(), cp.count, intervals, &roots)? != cp { return None; }
    if history && (answer.count != output.len() || answer.latest != output.last().copied()) { return None; }
    Some((answer, output))
}
pub fn verify_perfect_history(context: PerfectContext, cp: Checkpoint, key: &Hash, proof: &PerfectHistoryProof) -> Option<Vec<Occurrence>> {
    Some(verify_roots_for(context, cp, &cover(cp.count), key, &proof.roots, true)?.1)
}
pub fn verify_perfect_summary(context: PerfectContext, cp: Checkpoint, key: &Hash, proof: &PerfectSummaryProof) -> Option<PerfectAnswer> {
    Some(verify_roots_for(context, cp, &cover(cp.count), key, &proof.roots, false)?.0)
}
pub fn verify_perfect_latest(context: PerfectContext, cp: Checkpoint, key: &Hash, proof: &PerfectSummaryProof) -> Option<Option<Occurrence>> {
    Some(verify_perfect_summary(context, cp, key, proof)?.latest)
}
pub fn verify_perfect_suffix_absence(context: PerfectContext, cp: Checkpoint, key: &Hash, start: usize, proof: &PerfectSummaryProof) -> bool {
    start <= cp.count && verify_perfect_latest(context, cp, key, proof).is_some_and(|last| last.is_none_or(|last| last.position < start))
}
pub fn verify_perfect_source(context: PerfectContext, cp: Checkpoint, position: usize, proof: &SharedSourceProof) -> Option<Event> {
    verify_shared_source(context.chronology(), cp, position, proof)
}
pub fn verify_perfect_extension(context: PerfectContext, old: Checkpoint, new: Checkpoint, proof: &SharedExtensionProof) -> bool {
    verify_shared_extension(context.chronology(), old, new, proof)
}

#[cfg(test)]
#[path = "perfect_protocol_tests.rs"]
mod tests;
