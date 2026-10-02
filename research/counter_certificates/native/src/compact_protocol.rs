//! Complete compact digest-event query relation. Checkpoints must already be
//! source-authenticated and fully semantically audited. No seed RNG is supplied.
use sha2::{Digest, Sha256};
use crate::{BatchProof, BucketSeed, Checkpoint, Event, Group, Hash, Interval, Occurrence,
    SharedContext, SharedExtensionProof, SharedLabel, SharedSourceProof, SharedStep,
    SmallCatalogContext, SmallCatalogEntry, SmallCatalogOpening, WideCounterProof, WideCounterRoot,
    cover, shared_branch, shared_leaf, singleton_group, small_catalog_root,
    summarize_group, verify_shared_extension, verify_shared_path, verify_shared_source, verify_wide_counter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactContext { small: SmallCatalogContext, density: u8 }
impl CompactContext {
    pub fn new(log_context: Hash, density: u8, max_keys: u8) -> Option<Self> {
        if ![3, 4, 8, 16].contains(&density) { return None; }
        let mut h = Sha256::new(); h.update(b"ats-compact/archive-profile/v1\0");
        h.update(log_context); h.update([density]); h.update(256u16.to_be_bytes());
        Some(Self { small: SmallCatalogContext::new(h.finalize().into(), max_keys)?, density })
    }
    pub fn small(self) -> SmallCatalogContext { self.small }
    pub fn chronology(self) -> SharedContext { self.small.chronology() }
    pub fn density(self) -> u8 { self.density }
    pub fn buckets(self, distinct: usize) -> Option<usize> {
        if distinct == 0 { return None; }
        distinct.checked_mul(usize::from(self.density))?.checked_next_power_of_two()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactHeader { pub distinct: usize, pub seed: BucketSeed, pub counters: WideCounterRoot,
    pub births: usize, pub batch: Hash }
impl CompactHeader {
    pub fn valid(self, context: CompactContext, interval: Interval) -> bool {
        let Some(end) = interval.end() else { return false; };
        let size = end - interval.start;
        interval.height > 0 && self.distinct > usize::from(context.small.max_keys()) && self.distinct <= size
            && self.births <= self.distinct.min(size / 2) && (self.births != 0 || self.batch == [0; 32])
            && self.counters.block_bits == 256 && self.counters.total() == Some(size)
            && self.counters.counters() == context.buckets(self.distinct)
    }
    pub fn hash(self, context: CompactContext, interval: Interval) -> Hash {
        let mut h = Sha256::new(); h.update(b"ats-compact/header/v1\0"); h.update(context.chronology().binding());
        for value in [interval.start, interval.height as usize, self.distinct] { h.update((value as u64).to_be_bytes()); }
        h.update(self.seed.encode());
        for value in [self.counters.block_bits as usize, self.counters.bit_len, self.counters.node.ones] { h.update((value as u64).to_be_bytes()); }
        h.update(self.counters.node.hash); h.update((self.births as u64).to_be_bytes()); h.update(self.batch); h.finalize().into()
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactLargeOpening { pub header: CompactHeader, pub children: [Hash; 2] }
pub(crate) fn large_root(context: CompactContext, interval: Interval, opening: CompactLargeOpening) -> Option<Hash> {
    if !opening.header.valid(context, interval) { return None; }
    shared_branch(context.chronology(), interval, SharedLabel::Indexed(opening.header.hash(context, interval)), opening.children)
}
pub(crate) fn pair_root(context: CompactContext, interval: Interval, events: [Event; 2]) -> Option<Hash> {
    if interval.height != 1 || events[0].key == events[1].key { return None; }
    interval.end()?;
    shared_branch(context.chronology(), interval, SharedLabel::Indexed([0; 32]),
        [shared_leaf(context.chronology(), interval.start, events[0])?, shared_leaf(context.chronology(), interval.start + 1, events[1])?])
}
pub(crate) fn compact_batch_leaf(context: CompactContext, interval: Interval, entry: SmallCatalogEntry) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-compact/batch-leaf/v1\0"); h.update(context.chronology().binding());
    for value in [interval.start, interval.height as usize, entry.group.count, entry.group.first, entry.group.last] { h.update((value as u64).to_be_bytes()); }
    h.update(entry.key); h.update(entry.group.hash); h.update(entry.last_record); h.finalize().into()
}
pub(crate) fn compact_batch_branch(context: CompactContext, interval: Interval, children: [Hash; 2]) -> Hash {
    let mut h = Sha256::new(); h.update(b"ats-compact/batch-branch/v1\0"); h.update(context.chronology().binding());
    h.update((interval.start as u64).to_be_bytes()); h.update((interval.height as u64).to_be_bytes());
    h.update(children[0]); h.update(children[1]); h.finalize().into()
}
pub fn verify_compact_batch(context: CompactContext, interval: Interval, count: usize, root: Hash,
    entry: SmallCatalogEntry, proof: &BatchProof) -> bool {
    if count == 0 || proof.index >= count || entry.group.birth() != Some(interval) { return false; }
    let (mut lo, mut hi) = (0, count); let mut directions = Vec::new();
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if proof.index < mid { directions.push(false); hi = mid; } else { directions.push(true); lo = mid; }
    }
    if directions.len() != proof.siblings.len() { return false; }
    let mut value = compact_batch_leaf(context, interval, entry);
    for (&right, &sibling) in directions.iter().rev().zip(&proof.siblings) {
        value = compact_batch_branch(context, interval, if right { [sibling, value] } else { [value, sibling] });
    }
    value == root
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactTailProof { pub record: Hash, pub path: Vec<SharedStep> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactBirth {
    Leaf,
    Dense { children: [Hash; 2], last_path: Vec<SharedStep> },
    Small(SmallCatalogOpening),
    Large { opening: CompactLargeOpening, batch: BatchProof },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompactGroupCertificate {
    Local(BatchProof),
    Remote { birth: CompactBirth, path: Vec<SharedStep> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactClaim { pub group: Group, pub last_record: Hash, pub certificate: CompactGroupCertificate }

fn dense(group: Group, interval: Interval) -> Option<()> {
    let end = interval.end()?;
    (group.count == end - interval.start && group.first == interval.start && group.last == end - 1).then_some(())
}
fn verify_tail(context: CompactContext, interval: Interval, root: Hash, key: &Hash, record: Hash, path: &[SharedStep]) -> Option<Occurrence> {
    let position = interval.end()?.checked_sub(1)?;
    let leaf = shared_leaf(context.chronology(), position, Event { key: *key, record })?;
    (verify_shared_path(context.chronology(), Interval { start: position, height: 0 }, interval, leaf, path)? == root)
        .then_some(Occurrence { position, record })
}
fn verify_claim(context: CompactContext, interval: Interval, root: Hash, header: CompactHeader,
    key: &Hash, claim: &CompactClaim) -> Option<Occurrence> {
    let group = claim.group; let birth = group.birth()?;
    if !interval.contains(birth) { return None; }
    let entry = SmallCatalogEntry { key: *key, group, last_record: claim.last_record };
    match &claim.certificate {
        CompactGroupCertificate::Local(proof) => {
            if birth != interval || !verify_compact_batch(context, birth, header.births, header.batch, entry, proof) { return None; }
        }
        CompactGroupCertificate::Remote { birth: witness, path } => {
            if birth == interval { return None; }
            let born_root = match witness {
                CompactBirth::Leaf if birth.height == 0 => {
                    if singleton_group(&context.chronology().binding(), key, entry.latest()).ok()? != group { return None; }
                    group.hash
                }
                CompactBirth::Dense { children, last_path } if birth.height > 0 => {
                    dense(group, birth)?;
                    if shared_branch(context.chronology(), birth, SharedLabel::SingleKey(*key), *children)? != group.hash { return None; }
                    verify_tail(context, birth, group.hash, key, claim.last_record, last_path)?;
                    group.hash
                }
                CompactBirth::Small(opening) if birth.height > 1 => {
                    let root = small_catalog_root(context.small, birth, opening)?;
                    if !opening.entries.contains(&entry) { return None; }
                    root
                }
                CompactBirth::Large { opening, batch } => {
                    let root = large_root(context, birth, *opening)?;
                    if !verify_compact_batch(context, birth, opening.header.births, opening.header.batch, entry, batch) { return None; }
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
pub enum CompactQueryProof {
    Leaf(Event),
    Pair([Event; 2]),
    Dense { key: Hash, children: [Hash; 2], occurrences: Option<Vec<Occurrence>>, latest: Option<CompactTailProof> },
    Small { opening: SmallCatalogOpening, occurrences: Option<Vec<Occurrence>> },
    Zero { opening: CompactLargeOpening, counter: WideCounterProof },
    Group { opening: CompactLargeOpening, counter: WideCounterProof, claim: CompactClaim, occurrences: Option<Vec<Occurrence>> },
    Split { header: Hash, left: Box<CompactQueryProof>, right: Box<CompactQueryProof> },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactHistoryProof { pub roots: Vec<CompactQueryProof> }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactSummaryProof { pub roots: Vec<CompactQueryProof> }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompactAnswer { pub count: usize, pub latest: Option<Occurrence> }
impl CompactAnswer {
    fn include(&mut self, other: Self) -> Option<()> {
        if other.count == 0 { return other.latest.is_none().then_some(()); }
        let last = other.latest?;
        if self.latest.is_some_and(|before| before.position >= last.position) { return None; }
        self.count = self.count.checked_add(other.count)?; self.latest = Some(last); Some(())
    }
}
fn history_matches(context: CompactContext, key: &Hash, entry: SmallCatalogEntry, occurrences: &[Occurrence]) -> bool {
    occurrences.last().copied() == Some(entry.latest())
        && summarize_group(&context.chronology().binding(), key, occurrences).ok().and_then(|value| value.0) == Some(entry.group)
}
fn verify_node(context: CompactContext, interval: Interval, key: &Hash, proof: &CompactQueryProof,
    history: bool, output: &mut Vec<Occurrence>) -> Option<(Hash, CompactAnswer)> {
    let end = interval.end()?;
    let mut answer = CompactAnswer::default();
    let root = match proof {
        CompactQueryProof::Leaf(event) if interval.height == 0 => {
            if event.key == *key {
                let value = Occurrence { position: interval.start, record: event.record };
                answer = CompactAnswer { count: 1, latest: Some(value) }; if history { output.push(value); }
            }
            shared_leaf(context.chronology(), interval.start, *event)?
        }
        CompactQueryProof::Pair(events) => {
            let root = pair_root(context, interval, *events)?;
            for (offset, event) in events.iter().enumerate() {
                if event.key == *key {
                    let value = Occurrence { position: interval.start + offset, record: event.record };
                    answer.include(CompactAnswer { count: 1, latest: Some(value) })?; if history { output.push(value); }
                }
            }
            root
        }
        CompactQueryProof::Dense { key: sole, children, occurrences, latest } => {
            let root = shared_branch(context.chronology(), interval, SharedLabel::SingleKey(*sole), *children)?;
            if sole != key {
                if occurrences.is_some() || latest.is_some() { return None; }
            } else {
                let last = if history {
                    if latest.is_some() { return None; }
                    let values = occurrences.as_ref()?;
                    let group = summarize_group(&context.chronology().binding(), key, values).ok()?.0?;
                    dense(group, interval)?; if group.hash != root { return None; }
                    output.extend_from_slice(values); *values.last()?
                } else {
                    if occurrences.is_some() { return None; }
                    let last = latest.as_ref()?;
                    verify_tail(context, interval, root, key, last.record, &last.path)?
                };
                answer = CompactAnswer { count: end - interval.start, latest: Some(last) };
            }
            root
        }
        CompactQueryProof::Small { opening, occurrences } if interval.height > 1 => {
            let root = small_catalog_root(context.small, interval, opening)?;
            let entry = opening.entries.iter().find(|entry| entry.key == *key).copied();
            if history {
                let values = occurrences.as_ref()?;
                if entry.map_or(!values.is_empty(), |entry| !history_matches(context, key, entry, values)) { return None; }
                output.extend_from_slice(values);
            } else if occurrences.is_some() { return None; }
            if let Some(entry) = entry { answer = CompactAnswer { count: entry.group.count, latest: Some(entry.latest()) }; }
            root
        }
        CompactQueryProof::Zero { opening, counter } => {
            let root = large_root(context, interval, *opening)?;
            let bucket = opening.header.seed.bucket(key, opening.header.counters.counters()?)?;
            if !verify_wide_counter(opening.header.counters, bucket, 0, counter) { return None; }
            root
        }
        CompactQueryProof::Group { opening, counter, claim, occurrences } => {
            let root = large_root(context, interval, *opening)?;
            let bucket = opening.header.seed.bucket(key, opening.header.counters.counters()?)?;
            if !verify_wide_counter(opening.header.counters, bucket, claim.group.count, counter) { return None; }
            let last = verify_claim(context, interval, root, opening.header, key, claim)?;
            if history {
                let values = occurrences.as_ref()?;
                if !history_matches(context, key, SmallCatalogEntry { key: *key, group: claim.group, last_record: claim.last_record }, values) { return None; }
                output.extend_from_slice(values);
            } else if occurrences.is_some() { return None; }
            answer = CompactAnswer { count: claim.group.count, latest: Some(last) }; root
        }
        CompactQueryProof::Split { header, left, right } => {
            let (a, b) = interval.children()?;
            let (left, x) = verify_node(context, a, key, left, history, output)?;
            let (right, y) = verify_node(context, b, key, right, history, output)?;
            answer.include(x)?; answer.include(y)?;
            shared_branch(context.chronology(), interval, SharedLabel::Indexed(*header), [left, right])?
        }
        _ => return None,
    };
    if answer.count > end - interval.start || answer.latest.is_some_and(|last| last.position < interval.start || last.position >= end) { return None; }
    Some((root, answer))
}
pub(crate) fn verify_roots_for(context: CompactContext, cp: Checkpoint, intervals: &[Interval], key: &Hash,
    proof: &[CompactQueryProof], history: bool) -> Option<(CompactAnswer, Vec<Occurrence>)> {
    if intervals.len() != proof.len() { return None; }
    let mut roots = Vec::new(); let mut output = Vec::new(); let mut answer = CompactAnswer::default();
    for (&interval, proof) in intervals.iter().zip(proof) {
        let (root, part) = verify_node(context, interval, key, proof, history, &mut output)?;
        roots.push(root); answer.include(part)?;
    }
    if crate::protocol::checkpoint_for_cover(&context.chronology().binding(), cp.count, intervals, &roots)? != cp { return None; }
    if history && (answer.count != output.len() || answer.latest != output.last().copied()) { return None; }
    Some((answer, output))
}
pub fn verify_compact_history(context: CompactContext, cp: Checkpoint, key: &Hash, proof: &CompactHistoryProof) -> Option<Vec<Occurrence>> {
    Some(verify_roots_for(context, cp, &cover(cp.count), key, &proof.roots, true)?.1)
}
pub fn verify_compact_summary(context: CompactContext, cp: Checkpoint, key: &Hash, proof: &CompactSummaryProof) -> Option<CompactAnswer> {
    Some(verify_roots_for(context, cp, &cover(cp.count), key, &proof.roots, false)?.0)
}
pub fn verify_compact_latest(context: CompactContext, cp: Checkpoint, key: &Hash, proof: &CompactSummaryProof) -> Option<Option<Occurrence>> {
    Some(verify_compact_summary(context, cp, key, proof)?.latest)
}
pub fn verify_compact_suffix_absence(context: CompactContext, cp: Checkpoint, key: &Hash, start: usize, proof: &CompactSummaryProof) -> bool {
    start <= cp.count && verify_compact_latest(context, cp, key, proof).is_some_and(|last| last.is_none_or(|last| last.position < start))
}
pub fn verify_compact_source(context: CompactContext, cp: Checkpoint, position: usize, proof: &SharedSourceProof) -> Option<Event> {
    verify_shared_source(context.chronology(), cp, position, proof)
}
pub fn verify_compact_extension(context: CompactContext, old: Checkpoint, new: Checkpoint, proof: &SharedExtensionProof) -> bool {
    verify_shared_extension(context.chronology(), old, new, proof)
}
