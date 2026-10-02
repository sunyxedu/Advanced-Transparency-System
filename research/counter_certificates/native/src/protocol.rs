use sha2::{Digest, Sha256};

use crate::{BucketSeed, CounterProof, CounterRoot, Group, Hash, Interval, Occurrence,
    bucket_count, integer, singleton_group, summarize_group, verify_counter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event { pub key: Hash, pub record: Hash }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub distinct: usize,
    pub seed: BucketSeed,
    pub counters: CounterRoot,
    pub births: usize,
    pub batch: Hash,
}

impl Header {
    pub fn valid(self, interval: Interval) -> bool {
        let Some(end) = interval.end() else { return false; };
        if interval.height == 0 { return false; }
        let size = end - interval.start;
        self.distinct > 0 && self.distinct <= size && self.births <= self.distinct.min(size / 2)
            && self.counters.counters() == bucket_count(self.distinct)
            && self.counters.total() == Some(size)
            && self.counters.block_bits == usize::BITS - end.leading_zeros()
    }

    pub fn hash(self, context: &Hash, interval: Interval) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"ats-counter/header/v1\0");
        hash.update(context);
        for value in [interval.start, interval.height as usize, self.distinct] { integer(&mut hash, value); }
        hash.update(self.seed.encode());
        for value in [self.counters.block_bits as usize, self.counters.summary.bit_len, self.counters.summary.ones] {
            integer(&mut hash, value);
        }
        hash.update(self.counters.summary.hash);
        integer(&mut hash, self.births);
        hash.update(self.batch);
        hash.finalize().into()
    }
}

pub fn branch_root(context: &Hash, interval: Interval, header: Hash, children: [Hash; 2]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/chronicle/v1\0");
    hash.update(context);
    integer(&mut hash, interval.start);
    integer(&mut hash, interval.height as usize);
    hash.update(header);
    for child in children { hash.update(child); }
    hash.finalize().into()
}

pub fn cover(count: usize) -> Vec<Interval> {
    let mut result = Vec::new();
    let mut start = 0usize;
    for height in (0..usize::BITS - count.leading_zeros()).rev() {
        let size = 1usize << height;
        if count & size != 0 {
            result.push(Interval { start, height });
            start += size;
        }
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint { pub count: usize, pub root: Hash }

pub(crate) fn empty_fold(context: &Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/peak-empty/v1\0");
    hash.update(context);
    hash.finalize().into()
}

pub(crate) fn fold_peak(context: &Hash, interval: Interval, before: Hash, root: Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/peak-fold/v1\0");
    hash.update(context);
    integer(&mut hash, interval.start);
    integer(&mut hash, interval.height as usize);
    hash.update(before);
    hash.update(root);
    hash.finalize().into()
}

pub(crate) fn checkpoint_from_fold(context: &Hash, count: usize, folded: Hash) -> Checkpoint {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/checkpoint/v2\0");
    hash.update(context);
    integer(&mut hash, count);
    hash.update(folded);
    Checkpoint { count, root: hash.finalize().into() }
}

pub fn checkpoint(context: &Hash, count: usize, roots: &[Hash]) -> Option<Checkpoint> {
    if roots.len() != count.count_ones() as usize { return None; }
    checkpoint_for_cover(context, count, &cover(count), roots)
}

pub(crate) fn checkpoint_for_cover(context: &Hash, count: usize, intervals: &[Interval], roots: &[Hash]) -> Option<Checkpoint> {
    if intervals.len() != roots.len() { return None; }
    let mut folded = empty_fold(context);
    let mut position = 0;
    for (&interval, &root) in intervals.iter().zip(roots) {
        if interval.start != position { return None; }
        position = interval.end()?;
        if position > count { return None; }
        folded = fold_peak(context, interval, folded, root);
    }
    if position != count { return None; }
    Some(checkpoint_from_fold(context, count, folded))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchEntry { pub key: Hash, pub group: Group }

pub(crate) fn batch_leaf(context: &Hash, interval: Interval, entry: BatchEntry) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/batch-leaf/v1\0");
    hash.update(context);
    for value in [interval.start, interval.height as usize, entry.group.count, entry.group.first, entry.group.last] {
        integer(&mut hash, value);
    }
    hash.update(entry.key);
    hash.update(entry.group.hash);
    hash.finalize().into()
}

pub(crate) fn batch_branch(context: &Hash, interval: Interval, left: Hash, right: Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/batch-branch/v1\0");
    hash.update(context);
    integer(&mut hash, interval.start);
    integer(&mut hash, interval.height as usize);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

pub(crate) fn empty_batch(context: &Hash, interval: Interval) -> Hash {
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/batch-empty/v1\0");
    hash.update(context);
    integer(&mut hash, interval.start);
    integer(&mut hash, interval.height as usize);
    hash.finalize().into()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchProof { pub index: usize, pub siblings: Vec<Hash> }

#[derive(Clone, Debug)]
pub(crate) struct Batch { pub entries: Vec<BatchEntry>, pub hashes: Vec<Hash>, pub root: Hash }

impl Batch {
    pub fn build(context: &Hash, interval: Interval, entries: Vec<BatchEntry>) -> Option<Self> {
        if entries.iter().any(|entry| entry.group.birth() != Some(interval))
            || entries.windows(2).any(|pair| pair[0].key >= pair[1].key) { return None; }
        let mut result = Self { hashes: Vec::with_capacity(entries.len().saturating_mul(2).saturating_sub(1)),
            root: empty_batch(context, interval), entries };
        if !result.entries.is_empty() {
            result.root = result.build_range(context, interval, 0, result.entries.len());
        }
        Some(result)
    }

    fn build_range(&mut self, context: &Hash, interval: Interval, lo: usize, hi: usize) -> Hash {
        let root = if hi - lo == 1 { batch_leaf(context, interval, self.entries[lo]) } else {
            let mid = lo + (hi - lo) / 2;
            let left = self.build_range(context, interval, lo, mid);
            let right = self.build_range(context, interval, mid, hi);
            batch_branch(context, interval, left, right)
        };
        self.hashes.push(root);
        root
    }

    pub fn prove(&self, index: usize) -> Option<BatchProof> {
        if index >= self.entries.len() { return None; }
        let (mut lo, mut hi, mut node) = (0, self.entries.len(), self.hashes.len() - 1);
        let mut siblings = Vec::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let left = node - 2 * (hi - mid);
            let right = node - 1;
            if index < mid { siblings.push(self.hashes[right]); hi = mid; node = left; }
            else { siblings.push(self.hashes[left]); lo = mid; node = right; }
        }
        siblings.reverse();
        Some(BatchProof { index, siblings })
    }
}

pub fn verify_batch(context: &Hash, interval: Interval, count: usize, root: Hash, entry: BatchEntry, proof: &BatchProof) -> bool {
    if count == 0 || proof.index >= count || entry.group.birth() != Some(interval) { return false; }
    let (mut lo, mut hi) = (0, count);
    let mut directions = Vec::new();
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if proof.index < mid { directions.push(false); hi = mid; }
        else { directions.push(true); lo = mid; }
    }
    if directions.len() != proof.siblings.len() { return false; }
    let mut computed = batch_leaf(context, interval, entry);
    for (&right, &sibling) in directions.iter().rev().zip(&proof.siblings) {
        computed = if right { batch_branch(context, interval, sibling, computed) }
            else { batch_branch(context, interval, computed, sibling) };
    }
    computed == root
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChronicleStep { pub header: Hash, pub sibling: Hash }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BirthProof { pub header: Header, pub children: [Hash; 2], pub batch: BatchProof }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupCertificate { pub birth: Option<BirthProof>, pub path: Vec<ChronicleStep> }

pub fn verify_chronicle(context: &Hash, mut interval: Interval, ancestor: Interval, mut root: Hash, path: &[ChronicleStep]) -> Option<Hash> {
    if !ancestor.contains(interval) || path.len() != (ancestor.height - interval.height) as usize { return None; }
    for step in path {
        let height = interval.height.checked_add(1)?;
        let size = 1usize.checked_shl(height)?;
        let parent = Interval { start: interval.start & !(size - 1), height };
        let children = if interval.start == parent.start { [root, step.sibling] } else { [step.sibling, root] };
        root = branch_root(context, parent, step.header, children);
        interval = parent;
    }
    (interval == ancestor).then_some(root)
}

// The caller has reconstructed `group` from the requested key and occurrences.
fn verify_group_certificate(context: &Hash, key: &Hash, group: Group, interval: Interval, root: Hash, proof: &GroupCertificate) -> bool {
    let Some(birth) = group.birth() else { return false; };
    if !interval.contains(birth) { return false; }
    let born_root = if birth.height == 0 {
        if proof.birth.is_some() { return false; }
        group.hash
    } else {
        let Some(witness) = &proof.birth else { return false; };
        if !witness.header.valid(birth) || !verify_batch(context, birth, witness.header.births,
            witness.header.batch, BatchEntry { key: *key, group }, &witness.batch) { return false; }
        branch_root(context, birth, witness.header.hash(context, birth), witness.children)
    };
    verify_chronicle(context, birth, interval, born_root, &proof.path) == Some(root)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryProof {
    Leaf(Event),
    Zero { header: Header, children: [Hash; 2], counter: CounterProof },
    Group { header: Header, children: [Hash; 2], counter: CounterProof,
        occurrences: Vec<Occurrence>, certificate: GroupCertificate },
    /// Summary-only terminal. Full-history verification deliberately rejects it.
    Claim { header: Header, children: [Hash; 2], counter: CounterProof, group: Group,
        certificate: GroupCertificate, singleton_record: Option<Hash> },
    Split { header: Hash, left: Box<QueryProof>, right: Box<QueryProof> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryProof { pub roots: Vec<QueryProof> }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SummaryProof { pub roots: Vec<QueryProof> }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SummaryAnswer { pub count: usize, pub last: Option<usize> }

impl SummaryAnswer {
    fn include(&mut self, count: usize, last: usize) -> Option<()> {
        if count == 0 || self.last.is_some_and(|previous| previous >= last) { return None; }
        self.count = self.count.checked_add(count)?;
        self.last = Some(last);
        Some(())
    }
}

pub(crate) fn verify_query(context: &Hash, interval: Interval, key: &Hash, proof: &QueryProof, output: &mut Vec<Occurrence>) -> Option<Hash> {
    let end = interval.end()?;
    if let QueryProof::Leaf(event) = proof {
        if interval.height != 0 { return None; }
        let occurrence = Occurrence { position: interval.start, record: event.record };
        let group = singleton_group(context, &event.key, occurrence).ok()?;
        if event.key == *key { output.push(occurrence); }
        return Some(group.hash);
    }
    let (left_interval, right_interval) = interval.children()?;
    if let QueryProof::Split { header, left, right } = proof {
        let left = verify_query(context, left_interval, key, left, output)?;
        let right = verify_query(context, right_interval, key, right, output)?;
        return Some(branch_root(context, interval, *header, [left, right]));
    }
    let (header, children, counter) = match proof {
        QueryProof::Zero { header, children, counter } | QueryProof::Group { header, children, counter, .. } => (header, children, counter),
        _ => return None,
    };
    if !header.valid(interval) { return None; }
    let bucket = header.seed.bucket(key, header.counters.counters()?)?;
    let root = branch_root(context, interval, header.hash(context, interval), *children);
    match proof {
        QueryProof::Zero { .. } => {
            if !verify_counter(header.counters, bucket, 0, counter) { return None; }
        }
        QueryProof::Group { occurrences, certificate, .. } => {
            if occurrences.is_empty() || occurrences.len() > end - interval.start { return None; }
            if occurrences[0].position < interval.start || occurrences.last()?.position >= end { return None; }
            if !verify_counter(header.counters, bucket, occurrences.len(), counter) { return None; }
            let group = summarize_group(context, key, occurrences).ok()?.0?;
            if !verify_group_certificate(context, key, group, interval, root, certificate) { return None; }
            output.extend_from_slice(occurrences);
        }
        _ => return None,
    }
    Some(root)
}

/// The checkpoint must have been authenticated AND certified by full semantic
/// replay. Merkle binding alone does not establish that its counters are true.
pub fn verify_history(context: &Hash, checkpoint_value: Checkpoint, key: &Hash, proof: &HistoryProof) -> Option<Vec<Occurrence>> {
    let intervals = cover(checkpoint_value.count);
    if intervals.len() != proof.roots.len() { return None; }
    let mut output = Vec::new();
    let roots: Option<Vec<_>> = intervals.into_iter().zip(&proof.roots)
        .map(|(interval, node)| verify_query(context, interval, key, node, &mut output)).collect();
    if checkpoint(context, checkpoint_value.count, &roots?)? != checkpoint_value { return None; }
    Some(output)
}

pub(crate) fn verify_summary_query(context: &Hash, interval: Interval, key: &Hash, proof: &QueryProof, answer: &mut SummaryAnswer) -> Option<Hash> {
    let end = interval.end()?;
    if let QueryProof::Leaf(event) = proof {
        if interval.height != 0 { return None; }
        let group = singleton_group(context, &event.key, Occurrence { position: interval.start, record: event.record }).ok()?;
        if event.key == *key { answer.include(1, interval.start)?; }
        return Some(group.hash);
    }
    let (a, b) = interval.children()?;
    if let QueryProof::Split { header, left, right } = proof {
        let left = verify_summary_query(context, a, key, left, answer)?;
        let right = verify_summary_query(context, b, key, right, answer)?;
        return Some(branch_root(context, interval, *header, [left, right]));
    }
    let (header, children, counter) = match proof {
        QueryProof::Zero { header, children, counter } | QueryProof::Claim { header, children, counter, .. } => (header, children, counter),
        _ => return None,
    };
    if !header.valid(interval) { return None; }
    let bucket = header.seed.bucket(key, header.counters.counters()?)?;
    let root = branch_root(context, interval, header.hash(context, interval), *children);
    match proof {
        QueryProof::Zero { .. } => {
            if !verify_counter(header.counters, bucket, 0, counter) { return None; }
        }
        QueryProof::Claim { group, certificate, singleton_record, .. } => {
            if group.count == 0 || group.count > end - interval.start || group.first < interval.start || group.last >= end { return None; }
            if group.count == 1 {
                let record = (*singleton_record)?;
                let computed = singleton_group(context, key, Occurrence { position: group.first, record }).ok()?;
                if computed != *group { return None; }
            } else if singleton_record.is_some() { return None; }
            if !verify_counter(header.counters, bucket, group.count, counter)
                || !verify_group_certificate(context, key, *group, interval, root, certificate) { return None; }
            answer.include(group.count, group.last)?;
        }
        _ => return None,
    }
    Some(root)
}

/// Authenticates count and last position without expanding a key's history.
/// Certified birth summaries require the SAME full semantic replay premise
/// as the full-history verifier. A plain signature on an arbitrary root is
/// insufficient to establish that a summary contains real source records.
pub fn verify_summary(context: &Hash, cp: Checkpoint, key: &Hash, proof: &SummaryProof) -> Option<SummaryAnswer> {
    let intervals = cover(cp.count);
    if intervals.len() != proof.roots.len() { return None; }
    let mut answer = SummaryAnswer::default();
    let roots: Option<Vec<_>> = intervals.into_iter().zip(&proof.roots)
        .map(|(interval, node)| verify_summary_query(context, interval, key, node, &mut answer)).collect();
    if answer.count > cp.count || checkpoint(context, cp.count, &roots?)? != cp { return None; }
    Some(answer)
}
