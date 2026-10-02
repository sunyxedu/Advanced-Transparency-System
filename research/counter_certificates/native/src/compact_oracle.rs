//! Test-only source reconstruction. No archive directories, stored groups,
//! packed counter arrays, batch trees or production hash encoders are read.
use std::collections::BTreeMap;
use sha2::{Digest, Sha256};
use crate::{BucketSeed, Checkpoint, CompactContext, CompactHeader, Event, Group, Hash, Interval,
    Occurrence, RankDigest, SharedLabel, SmallCatalogEntry, WideCounterRoot};

pub fn digest(bytes: &[u8]) -> Hash { Sha256::digest(bytes).into() }
fn number(bytes: &mut Vec<u8>, value: usize) { bytes.extend((value as u64).to_be_bytes()); }
pub fn key(value: usize) -> Hash { digest(&(value as u64).to_be_bytes()) }
pub fn events(pattern: usize, count: usize) -> Vec<Event> {
    (0..count).map(|i| Event { key: key(match pattern {
        0 => i, 1 => 0, 2 => i % 2, 3 => i % 3, 4 => i % 7,
        5 => if i % 2 == 0 { 0 } else { 1 + i / 2 }, 6 => (i / 4) % 3,
        7 => if i % 16 < 8 { i % 2 } else { 4 + i % 8 },
        _ => if i % 32 == 0 || i % 32 == 7 { 0 } else { i + 100 },
    }), record: digest(format!("compact-event/{i}").as_bytes()) }).collect()
}
pub fn seed(interval: Interval, zero: bool) -> BucketSeed {
    if zero { return BucketSeed { coefficients: [0; 4], offset: 0 }; }
    let mut bytes = Vec::new();
    for index in 0..3 {
        let mut input = b"compact-fixture-seed/".to_vec();
        number(&mut input, interval.start); number(&mut input, interval.height as usize); number(&mut input, index);
        bytes.extend(digest(&input));
    }
    let values: Vec<_> = bytes[..80].chunks_exact(16).map(|chunk| u128::from_be_bytes(chunk.try_into().unwrap())).collect();
    BucketSeed { coefficients: values[..4].try_into().unwrap(), offset: values[4] }
}
fn group(binding: Hash, key: Hash, values: &[Occurrence]) -> Group {
    let mut result = Group { count: values.len(), first: values[0].position, last: values.last().unwrap().position, hash: [0; 32] };
    let mut bytes = Vec::new();
    if values.len() == 1 {
        bytes.extend(b"ats-counter/group-leaf/v1\0"); bytes.extend(binding); bytes.extend(key);
        number(&mut bytes, result.first); bytes.extend(values[0].record);
    } else {
        let height = usize::BITS - (result.first ^ result.last).leading_zeros();
        let start = result.first / (1 << height) * (1 << height); let mid = start + (1 << (height - 1));
        let at = values.iter().take_while(|value| value.position < mid).count();
        let left = group(binding, key, &values[..at]); let right = group(binding, key, &values[at..]);
        bytes.extend(b"ats-counter/group-branch/v1\0"); bytes.extend(binding); bytes.extend(key);
        for value in [result.count, result.first, result.last, start, height as usize] { number(&mut bytes, value); }
        bytes.extend(left.hash); bytes.extend(right.hash);
    }
    result.hash = digest(&bytes); result
}
#[derive(Clone, Copy, Default)]
pub struct Stats {
    pub job_steps: usize, pub job_allocations: usize,
    pub merged: usize, pub joins: usize, pub single: usize, pub pair: usize, pub small: usize, pub large: usize,
    pub buckets: usize, pub bucket_additions: usize, pub words: usize, pub markers: usize,
    pub counter_hashes: usize, pub counter_bytes: u128, pub counter_compressions: u128,
    pub births: usize, pub batch_hashes: usize,
}
impl Stats {
    pub fn hashes(self, count: usize) -> usize {
        count + self.joins + self.pair + 2 * self.small + 2 * self.large + self.counter_hashes + self.batch_hashes + 2 * count + 2
    }
}
fn counter_subtree(bits: &[bool], lo: usize, hi: usize, stats: &mut Stats) -> (usize, RankDigest) {
    let start = lo * 256; let end = (hi * 256).min(bits.len()); let length = end - start;
    let mut bytes = Vec::new();
    let ones = if hi - lo == 1 {
        bytes.extend(b"ats-wide/leaf/v1\0"); bytes.extend((length as u16).to_be_bytes());
        let mut words = vec![0u8; length.div_ceil(64) * 8];
        for (offset, bit) in bits[start..end].iter().enumerate() { if *bit { words[offset / 8] |= 1 << (offset % 8); } }
        bytes.extend(words); bits[start..end].iter().filter(|&&bit| bit).count()
    } else {
        let mid = lo + (hi - lo) / 2;
        let left = counter_subtree(bits, lo, mid, stats); let right = counter_subtree(bits, mid, hi, stats);
        bytes.extend(b"ats-wide/branch/v1\0");
        for (len, node) in [left, right] { number(&mut bytes, len); number(&mut bytes, node.ones); bytes.extend(node.hash); }
        left.1.ones + right.1.ones
    };
    stats.counter_hashes += 1; stats.counter_bytes += bytes.len() as u128;
    stats.counter_compressions += (bytes.len() as u128 + 9).div_ceil(64);
    (length, RankDigest { ones, hash: digest(&bytes) })
}
fn counters(counts: &[usize], stats: &mut Stats) -> WideCounterRoot {
    let mut bits = vec![true];
    for &count in counts { bits.extend(std::iter::repeat_n(false, count)); bits.push(true); }
    let (_, node) = counter_subtree(&bits, 0, bits.len().div_ceil(256), stats);
    stats.words += bits.len().div_ceil(64); stats.markers += counts.len() + 1;
    WideCounterRoot { block_bits: 256, bit_len: bits.len(), node }
}
fn batch(binding: Hash, interval: Interval, entries: &[SmallCatalogEntry]) -> Hash {
    if entries.is_empty() { return [0; 32]; }
    let mut bytes = Vec::new();
    if entries.len() == 1 {
        let entry = entries[0]; bytes.extend(b"ats-compact/batch-leaf/v1\0"); bytes.extend(binding);
        for value in [interval.start, interval.height as usize, entry.group.count, entry.group.first, entry.group.last] { number(&mut bytes, value); }
        bytes.extend(entry.key); bytes.extend(entry.group.hash); bytes.extend(entry.last_record);
    } else {
        let mid = entries.len() / 2; bytes.extend(b"ats-compact/batch-branch/v1\0"); bytes.extend(binding);
        number(&mut bytes, interval.start); number(&mut bytes, interval.height as usize);
        bytes.extend(batch(binding, interval, &entries[..mid])); bytes.extend(batch(binding, interval, &entries[mid..]));
    }
    digest(&bytes)
}
pub struct Node { pub root: Hash, pub label: Option<SharedLabel>, pub entries: Vec<SmallCatalogEntry>, pub header: Option<CompactHeader> }
pub struct Oracle { pub context: CompactContext, pub events: Vec<Event>, pub nodes: BTreeMap<(usize, u32), Node>, pub cumulative: Vec<Stats> }
impl Oracle {
    pub fn new(density: u8, limit: u8, events: Vec<Event>, zero: bool) -> Self {
        Self::for_log([25; 32], density, limit, events, zero)
    }
    pub fn for_log(log: Hash, density: u8, limit: u8, events: Vec<Event>, zero: bool) -> Self {
        let context = CompactContext::new(log, density, limit).unwrap();
        let mut profile = b"ats-compact/archive-profile/v1\0".to_vec(); profile.extend(log); profile.push(density); profile.extend(256u16.to_be_bytes());
        let mut small = b"ats-small/catalog-profile/v1\0".to_vec(); small.extend(digest(&profile)); small.push(limit);
        let mut shared = b"ats-shared/chronology-profile/v1\0".to_vec(); shared.extend(digest(&small));
        let binding = digest(&shared); assert_eq!(context.chronology().binding(), binding);
        let mut nodes = BTreeMap::<(usize, u32), Node>::new(); let mut stats = Stats::default(); let mut cumulative = vec![stats];
        for end in 1..=events.len() {
            for height in 0..=end.trailing_zeros() {
                let size = 1 << height; let start = end - size; let interval = Interval { start, height };
                let mut histories = BTreeMap::<Hash, Vec<Occurrence>>::new();
                for position in start..end { histories.entry(events[position].key).or_default().push(Occurrence { position, record: events[position].record }); }
                let entries: Vec<_> = histories.iter().map(|(&key, values)| SmallCatalogEntry { key, group: group(binding, key, values), last_record: values.last().unwrap().record }).collect();
                let born: Vec<_> = entries.iter().filter(|entry| height > 0 && entry.group.first < start + size / 2 && entry.group.last >= start + size / 2).copied().collect();
                if height > 0 { stats.merged += entries.len(); stats.joins += born.len(); }
                let mut header = None;
                let (root, label) = if entries.len() == 1 {
                    if height > 0 { stats.single += 1; }
                    (entries[0].group.hash, (height > 0).then_some(SharedLabel::SingleKey(entries[0].key)))
                } else {
                    let header_hash = if height == 1 { stats.pair += 1; [0; 32] }
                    else if entries.len() <= usize::from(limit) {
                        stats.small += 1; let mut bytes = b"ats-small/catalog-header/v1\0".to_vec(); bytes.extend(binding);
                        for value in [start, height as usize, entries.len()] { number(&mut bytes, value); }
                        for entry in &entries {
                            bytes.extend(entry.key); for value in [entry.group.count, entry.group.first, entry.group.last] { number(&mut bytes, value); }
                            bytes.extend(entry.group.hash); bytes.extend(entry.last_record);
                        }
                        digest(&bytes)
                    } else {
                        stats.large += 1; let seed = seed(interval, zero);
                        let mut r = 1; while r < usize::from(density) * entries.len() { r *= 2; }
                        let mut counts = vec![0; r];
                        // The routing primitive has its own full-width fixtures;
                        // its source-only use here does not read stored buckets.
                        for entry in &entries { counts[seed.bucket(&entry.key, r).unwrap()] += entry.group.count; }
                        stats.buckets += r; stats.bucket_additions += entries.len(); stats.births += born.len();
                        stats.batch_hashes += if born.is_empty() { 0 } else { 2 * born.len() - 1 };
                        let counter = counters(&counts, &mut stats); let batch = batch(binding, interval, &born);
                        let mut bytes = b"ats-compact/header/v1\0".to_vec(); bytes.extend(binding);
                        for value in [start, height as usize, entries.len()] { number(&mut bytes, value); }
                        bytes.extend(seed.encode()); for value in [256, counter.bit_len, counter.node.ones] { number(&mut bytes, value); }
                        bytes.extend(counter.node.hash); number(&mut bytes, born.len()); bytes.extend(batch);
                        header = Some(CompactHeader { distinct: entries.len(), seed, counters: counter, births: born.len(), batch }); digest(&bytes)
                    };
                    let mut bytes = b"ats-shared/indexed-branch/v1\0".to_vec(); bytes.extend(binding);
                    number(&mut bytes, start); number(&mut bytes, height as usize); bytes.extend(header_hash);
                    bytes.extend(nodes[&(start, height - 1)].root); bytes.extend(nodes[&(start + size / 2, height - 1)].root);
                    (digest(&bytes), Some(SharedLabel::Indexed(header_hash)))
                };
                if height > 0 {
                    let d = entries.len(); let g = born.len();
                    let (steps, allocations) = if d == 1 { (d + 2, 1) }
                        else if height == 1 { (d + 3, 1) }
                        else if d <= usize::from(limit) { (2 * d + 5, 3) }
                        else {
                            let r = header.unwrap().counters.node.ones - 1;
                            let p = (size + r + 1).div_ceil(64); let w = (size + r + 1).div_ceil(256);
                            (2 * d + 2 * r + p + 4 * w + 13 + if g == 0 { 0 } else { 4 * g - 3 },
                                4 + usize::from(w > 1) + 2 * usize::from(g > 0) + usize::from(g > 1))
                        };
                    stats.job_steps += steps; stats.job_allocations += allocations;
                }
                nodes.insert((start, height), Node { root, label, entries, header });
            }
            cumulative.push(stats);
        }
        Self { context, events, nodes, cumulative }
    }
    pub fn root(&self, interval: Interval) -> Hash { self.nodes[&(interval.start, interval.height)].root }
    pub fn history(&self, count: usize, key: Hash) -> Vec<Occurrence> {
        (0..count).filter_map(|position| (self.events[position].key == key).then_some(Occurrence { position, record: self.events[position].record })).collect()
    }
    pub fn checkpoint(&self, count: usize) -> Checkpoint {
        let binding = self.context.chronology().binding();
        let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(binding); let mut folded = digest(&bytes);
        let mut start = 0;
        while start < count {
            let mut height = 0; let mut size = 1;
            while size <= (count - start) / 2 && start % (2 * size) == 0 { size *= 2; height += 1; }
            let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(binding);
            number(&mut bytes, start); number(&mut bytes, height); bytes.extend(folded); bytes.extend(self.nodes[&(start, height as u32)].root);
            folded = digest(&bytes); start += size;
        }
        let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(binding); number(&mut bytes, count); bytes.extend(folded);
        Checkpoint { count, root: digest(&bytes) }
    }
}
