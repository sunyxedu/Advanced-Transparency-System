//! Test-only raw bytes and source reconstruction. No production mapper,
//! raw encoder, persistent nodes or retained index roots supply expected data.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use crate::compact_oracle::{Oracle, digest};

#[derive(Clone, Copy)]
pub struct Mapper;
impl ProjectionMapper for Mapper {
    fn id(&self) -> Hash { [73; 32] }
    fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, crate::MappingError> {
        use crate::MappingError::*;
        let (&count, mut tail) = input.split_first().ok_or(MalformedRecord)?;
        if count == 255 { return Err(UnsupportedRecord); }
        let mut labels = Vec::new();
        for _ in 0..count {
            let (&size, rest) = tail.split_first().ok_or(MalformedRecord)?;
            if rest.len() < usize::from(size) { return Err(MalformedRecord); }
            labels.push(rest[..usize::from(size)].to_vec()); tail = &rest[usize::from(size)..];
        }
        Ok(labels)
    }
}
pub fn context(profile: RawIndexProfile) -> RawLogContext {
    RawLogContext { source_id: [91; 32], source_format: [27; 32], mapper_id: Mapper.id(), profile }
}
pub fn profiles() -> [RawIndexProfile; 4] {
    [RawIndexProfile::Persistent,
     RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: 0 },
     RawIndexProfile::Compact { density: 4, max_keys: 4, base_height: 2 },
     RawIndexProfile::Compact { density: 16, max_keys: 2, base_height: 4 }]
}
pub struct Fixture { pub raw: Vec<u8>, pub labels: BTreeSet<Vec<u8>>, pub duplicates: usize, pub label_bytes: usize }
pub fn fixture(position: usize) -> Fixture {
    let labels = match position % 7 {
        0 => vec![], 1 => vec![b"hot".to_vec(); 5],
        2 => vec![b"a".to_vec(), b"hot".to_vec(), b"a".to_vec()],
        3 => vec![vec![], vec![255, 0], b"hot".to_vec()],
        4 => (0..24u8).map(|i| vec![b'z', i]).collect(),
        5 => vec![b"a".to_vec(); 9], _ => vec![b"hot".to_vec(), vec![255, 0]],
    };
    let mut raw = vec![labels.len() as u8];
    for label in &labels { raw.push(label.len() as u8); raw.extend(label); }
    raw.extend([0, 255, (position % 14) as u8, 0]);
    Fixture { raw, duplicates: labels.len(), label_bytes: labels.iter().map(Vec::len).sum(), labels: labels.into_iter().collect() }
}
fn num(bytes: &mut Vec<u8>, value: usize) { bytes.extend((value as u64).to_be_bytes()); }
pub fn binding(ctx: RawLogContext) -> Hash {
    let mut bytes = b"ats-raw/projection-profile/v1\0".to_vec();
    bytes.extend(ctx.source_id); bytes.extend(ctx.source_format); bytes.extend(ctx.mapper_id); digest(&bytes)
}
pub fn key(label: &[u8]) -> Hash {
    let mut bytes = b"ats-raw/key/v1\0".to_vec(); bytes.extend(Mapper.id()); num(&mut bytes, label.len()); bytes.extend(label); digest(&bytes)
}
pub fn raw_leaf(raw: &[u8]) -> Hash { let mut bytes = vec![0]; bytes.extend(raw); digest(&bytes) }
pub fn source(fixtures: &[Fixture]) -> Hash {
    if fixtures.is_empty() { return digest(&[]); }
    if fixtures.len() == 1 { return raw_leaf(&fixtures[0].raw); }
    let middle = 1usize << (fixtures.len() - 1).ilog2(); let mut bytes = vec![1];
    bytes.extend(source(&fixtures[..middle])); bytes.extend(source(&fixtures[middle..])); digest(&bytes)
}
pub fn events(ctx: RawLogContext, position: usize, fixture: &Fixture) -> Vec<Event> {
    let mut keys: Vec<_> = fixture.labels.iter().map(|label| key(label)).collect(); keys.sort();
    let marker = digest(b"ats-raw/record-key/v1\0");
    std::iter::once((0, marker, keys.len())).chain(keys.iter().enumerate().map(|(i, &key)| (1, key, i)))
        .map(|(tag, key, auxiliary)| {
            let mut bytes = b"ats-raw/event/v1\0".to_vec(); bytes.extend(binding(ctx)); bytes.push(tag); bytes.extend(key);
            num(&mut bytes, position); num(&mut bytes, auxiliary); bytes.extend(raw_leaf(&fixture.raw));
            Event { key, record: digest(&bytes) }
        }).collect()
}
pub fn history(fixtures: &[Fixture], label: &[u8]) -> Vec<RawRecordResult> {
    fixtures.iter().enumerate().filter_map(|(position, f)| {
        if !f.labels.contains(label) { return None; }
        let mut keys: Vec<_> = f.labels.iter().map(|label| key(label)).collect(); keys.sort();
        Some(RawRecordResult { position, ordinal: keys.iter().position(|&k| k == key(label)).unwrap(), leaf_input: f.raw.clone() })
    }).collect()
}
pub fn checkpoint_digest(cp: RawLogCheckpoint) -> Hash {
    let mut bytes = b"ats-raw/checkpoint/v1\0".to_vec(); bytes.extend(cp.context.source_id);
    bytes.extend(cp.context.source_format); bytes.extend(cp.context.mapper_id);
    match cp.context.profile {
        RawIndexProfile::Persistent => bytes.push(1),
        RawIndexProfile::Temporal { arity_log, failure_bits } => { bytes.extend([5, arity_log]); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::Perfect { max_keys, failure_bits } => { bytes.extend([2, max_keys]); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::SetChain { failure_bits } => { bytes.push(3); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::CappedChain { failure_bits } => { bytes.push(4); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::Compact { density, max_keys, base_height } => { bytes.extend([0, density, max_keys]); bytes.extend(base_height.to_be_bytes()); }
    }
    num(&mut bytes, cp.source_count); bytes.extend(cp.source_root); num(&mut bytes, cp.index.count); bytes.extend(cp.index.root); digest(&bytes)
}
// A leaf stack computes the original ready cover without scheduler helpers.
fn cover(count: usize, base: u32) -> Vec<Interval> {
    let mut stack = Vec::<Interval>::new();
    for start in 0..count {
        stack.push(Interval { start, height: 0 });
        while stack.len() >= 2 {
            let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1];
            if a.height != b.height || a.start as u128 % (2u128 << a.height) != 0 { break; }
            let parent = Interval { start: a.start, height: a.height + 1 }; let size = 1u128 << parent.height;
            let ready = parent.start as u128 + size + if parent.height <= base { 0 } else { size >> base };
            if ready > count as u128 { break; }
            stack.truncate(n - 2); stack.push(parent);
        }
    }
    stack
}
pub enum IndexOracle { Compact { oracle: Oracle, base: u32 }, Persistent { bound: Hash, events: Vec<Event> },
    Perfect(crate::perfect_oracle::Oracle), Capped(crate::capped_chain::oracle::Fixture), SetChain { bound: Hash, leaves: Vec<SetChainLeaf> } }
impl IndexOracle {
    pub fn new(ctx: RawLogContext, fixtures: &[Fixture], zero: bool) -> Self {
        let events: Vec<Event> = fixtures.iter().enumerate().flat_map(|(i, f)| events(ctx, i, f)).collect();
        match ctx.profile {
            RawIndexProfile::Temporal { .. } => panic!("Temporal has a separate own-Event replay oracle"),
            RawIndexProfile::CappedChain { .. } => {
                assert!(!zero, "no bucket-seed mode in the Capped oracle");
                let count = events.len(); let mut f = crate::capped_chain::oracle::Fixture::for_log(binding(ctx), events);
                f.publish_to(count); Self::Capped(f)
            }
            RawIndexProfile::Perfect { max_keys, failure_bits } => {
                assert!(!zero, "no bucket-seed mode in the Perfect oracle");
                let mut bytes = b"ats-perfect/scheduled-profile/v1\0".to_vec(); bytes.extend(binding(ctx)); bytes.extend(failure_bits.to_be_bytes());
                Self::Perfect(crate::perfect_oracle::Oracle::for_log(digest(&bytes), max_keys, events))
            }
            RawIndexProfile::Persistent => Self::Persistent { bound: binding(ctx), events },
            RawIndexProfile::SetChain { .. } => {
                assert!(!zero, "no bucket-seed mode in the SetChain oracle");
                Self::SetChain { bound: crate::set_chain_oracle::binding(binding(ctx)),
                    leaves: crate::set_chain_oracle::leaves(binding(ctx), &events) }
            }
            RawIndexProfile::Compact { density, max_keys, base_height } => {
                let mut bytes = b"ats-compact/scheduled-profile/v1\0".to_vec(); bytes.extend(binding(ctx)); num(&mut bytes, base_height as usize);
                Self::Compact { oracle: Oracle::for_log(digest(&bytes), density, max_keys, events, zero), base: base_height }
            }
        }
    }
    pub fn checkpoint(&self, count: usize) -> Checkpoint {
        match self {
            Self::Capped(f) => f.cp(count),
            Self::SetChain { bound, leaves } => {
                let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(bound); let mut root = digest(&bytes);
                for interval in cover(count, 0) {
                    let node = crate::set_chain_oracle::Node::build(*bound, leaves, interval);
                    let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(bound);
                    num(&mut bytes, interval.start); num(&mut bytes, interval.height as usize);
                    bytes.extend(root); bytes.extend(node.root); root = digest(&bytes);
                }
                let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(bound); num(&mut bytes, count); bytes.extend(root);
                Checkpoint { count, root: digest(&bytes) }
            }
            Self::Perfect(oracle) => {
                let bound = oracle.context.chronology().binding();
                let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(bound); let mut root = digest(&bytes);
                for interval in cover(count, 0) {
                    let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(bound);
                    num(&mut bytes, interval.start); num(&mut bytes, interval.height as usize); bytes.extend(root); bytes.extend(oracle.root(interval)); root = digest(&bytes);
                }
                let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(bound); num(&mut bytes, count); bytes.extend(root);
                Checkpoint { count, root: digest(&bytes) }
            }
            Self::Persistent { bound, events } => persistent(*bound, &events[..count]),
            Self::Compact { oracle, base } => {
                let bound = oracle.context.chronology().binding();
                let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(bound); let mut root = digest(&bytes);
                for interval in cover(count, *base) {
                    let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(bound);
                    num(&mut bytes, interval.start); num(&mut bytes, interval.height as usize); bytes.extend(root); bytes.extend(oracle.root(interval)); root = digest(&bytes);
                }
                let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(bound); num(&mut bytes, count); bytes.extend(root);
                Checkpoint { count, root: digest(&bytes) }
            }
        }
    }
}
fn persistent(bound: Hash, events: &[Event]) -> Checkpoint {
    let mut bytes = b"ats-baseline/archive-profile/v1\0".to_vec(); bytes.extend(bound); let ctx = digest(&bytes);
    let mut groups = BTreeMap::<Hash, Vec<(usize, Hash)>>::new();
    for (i, event) in events.iter().enumerate() { groups.entry(event.key).or_default().push((i, event.record)); }
    let leaves: Vec<_> = groups.iter().map(|(&key, values)| {
        let mut bytes = b"ats-baseline/chain-empty/v1\0".to_vec(); bytes.extend(ctx); bytes.extend(key); let mut head = digest(&bytes);
        for (i, &(position, record)) in values.iter().enumerate() {
            let mut bytes = b"ats-baseline/chain-step/v1\0".to_vec(); bytes.extend(ctx); bytes.extend(key); bytes.extend(head);
            num(&mut bytes, i + 1); num(&mut bytes, position); bytes.extend(record); head = digest(&bytes);
        }
        let (position, record) = values.last().unwrap(); let mut bytes = b"ats-baseline/map-leaf/v1\0".to_vec();
        bytes.extend(ctx); bytes.extend(key); num(&mut bytes, values.len()); bytes.extend(head); num(&mut bytes, *position); bytes.extend(record);
        (key, digest(&bytes))
    }).collect();
    fn trie(ctx: Hash, leaves: &[(Hash, Hash)]) -> Hash {
        if leaves.is_empty() { let mut b = b"ats-baseline/map-empty/v1\0".to_vec(); b.extend(ctx); return digest(&b); }
        if leaves.len() == 1 { return leaves[0].1; }
        let first = leaves[0].0; let last = leaves.last().unwrap().0;
        let bit = (0..256).find(|&i| ((first[i / 8] ^ last[i / 8]) >> (7 - i % 8)) & 1 != 0).unwrap();
        let middle = leaves.iter().position(|(key, _)| (key[bit / 8] >> (7 - bit % 8)) & 1 != 0).unwrap();
        let mut bytes = b"ats-baseline/map-branch/v1\0".to_vec(); bytes.extend(ctx); bytes.extend((bit as u16).to_be_bytes());
        bytes.extend(trie(ctx, &leaves[..middle])); bytes.extend(trie(ctx, &leaves[middle..])); digest(&bytes)
    }
    fn perfect(events: &[Event]) -> Hash {
        let mut bytes = Vec::new();
        if events.len() == 1 { bytes.push(0); bytes.extend(events[0].key); bytes.extend(events[0].record); }
        else { bytes.push(1); bytes.extend(perfect(&events[..events.len()/2])); bytes.extend(perfect(&events[events.len()/2..])); }
        digest(&bytes)
    }
    let mut bytes = b"ats-baseline/map-checkpoint/v1\0".to_vec(); bytes.extend(ctx); num(&mut bytes, events.len()); bytes.extend(trie(ctx, &leaves)); let map = digest(&bytes);
    let mut bytes = b"ats-baseline/chrono-empty/v1\0".to_vec(); bytes.extend(ctx); let mut root = digest(&bytes); let mut start = 0;
    while start < events.len() {
        let height = (events.len() - start).ilog2(); let size = 1 << height;
        let mut bytes = b"ats-baseline/chrono-peak/v1\0".to_vec(); bytes.extend(ctx); num(&mut bytes, start); num(&mut bytes, height as usize);
        bytes.extend(root); bytes.extend(perfect(&events[start..start + size])); root = digest(&bytes); start += size;
    }
    let mut bytes = b"ats-baseline/chrono-checkpoint/v1\0".to_vec(); bytes.extend(ctx); num(&mut bytes, events.len()); bytes.extend(root); let chrono = digest(&bytes);
    let mut bytes = b"ats-baseline/archive-checkpoint/v1\0".to_vec(); bytes.extend(ctx); num(&mut bytes, events.len()); bytes.extend(map); bytes.extend(chrono);
    Checkpoint { count: events.len(), root: digest(&bytes) }
}
