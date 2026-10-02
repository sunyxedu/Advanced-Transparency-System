//! Test-only source-scanned catalogs and literal commitment encodings. This
//! deliberately retains full catalogs and rebuilds batches recursively; it is
//! not an efficient producer or a capacity result. The separately checked
//! physical-slot builder supplies its own table and detached slot openings.
use std::collections::BTreeMap;
use ats_grouped_catalog_research::SelectIndex;
use sha2::{Digest, Sha256};
use crate::{BatchProof, Checkpoint, Event, Group, Hash, ImplicitInverseIndex, Interval, Occurrence,
    PerfectBirth, PerfectClaim, PerfectContext, PerfectGroupCertificate, PerfectHeader, PerfectHistoryProof,
    PerfectLargeOpening, PerfectOccupant, PerfectQueryProof, PerfectSlotRoot, PerfectSlotTable,
    PerfectSummaryProof, PerfectTailProof, SharedExtensionProof, SharedIntervalProof, SharedLabel,
    SharedSourceProof, SharedStep, SmallCatalogEntry, SmallCatalogOpening};

pub fn digest(bytes: &[u8]) -> Hash { Sha256::digest(bytes).into() }
fn number(bytes: &mut Vec<u8>, n: usize) { bytes.extend((n as u64).to_be_bytes()); }
pub fn key(i: usize) -> Hash { digest(&(i as u64).to_be_bytes()) }
pub fn events(pattern: usize, length: usize) -> Vec<Event> { crate::compact_oracle::events(pattern, length) }
pub fn ranges(mut start: usize, end: usize) -> Vec<Interval> {
    let mut result = Vec::new();
    while start < end {
        let (mut size, mut height) = (1, 0);
        while size <= (end - start) / 2 && start % (2 * size) == 0 { size *= 2; height += 1; }
        result.push(Interval { start, height }); start += size;
    }
    result
}
fn source_group(binding: Hash, key: Hash, values: &[Occurrence]) -> Group {
    let mut result = Group { count: values.len(), first: values[0].position, last: values.last().unwrap().position, hash: [0; 32] };
    let mut bytes = Vec::new();
    if values.len() == 1 {
        bytes.extend(b"ats-counter/group-leaf/v1\0"); bytes.extend(binding); bytes.extend(key);
        number(&mut bytes, result.first); bytes.extend(values[0].record);
    } else {
        let height = usize::BITS - (result.first ^ result.last).leading_zeros();
        let start = result.first / (1 << height) * (1 << height); let mid = start + (1 << (height - 1));
        let at = values.iter().take_while(|value| value.position < mid).count();
        let left = source_group(binding, key, &values[..at]); let right = source_group(binding, key, &values[at..]);
        bytes.extend(b"ats-counter/group-branch/v1\0"); bytes.extend(binding); bytes.extend(key);
        for value in [result.count, result.first, result.last, start, height as usize] { number(&mut bytes, value); }
        bytes.extend(left.hash); bytes.extend(right.hash);
    }
    result.hash = digest(&bytes); result
}
pub fn slots_hash(slots: PerfectSlotRoot, binding: Hash) -> Hash {
    let mut bytes = b"ats-perfect-slots/root/v1\0".to_vec(); bytes.extend(binding);
    number(&mut bytes, slots.distinct); bytes.extend(slots.seed);
    for root in [slots.orientation, slots.counters] {
        for n in [root.block_bits as usize, root.bit_len, root.node.ones] { number(&mut bytes, n); }
        bytes.extend(root.node.hash);
    }
    digest(&bytes)
}
pub fn header_hash(binding: Hash, interval: Interval, header: PerfectHeader) -> Hash {
    let mut bytes = b"ats-perfect/header/v1\0".to_vec(); bytes.extend(binding);
    number(&mut bytes, interval.start); number(&mut bytes, interval.height as usize);
    bytes.extend(slots_hash(header.slots, binding)); number(&mut bytes, header.births); bytes.extend(header.batch); digest(&bytes)
}
pub fn indexed_root(binding: Hash, interval: Interval, header: Hash, children: [Hash; 2]) -> Hash {
    let mut bytes = b"ats-shared/indexed-branch/v1\0".to_vec(); bytes.extend(binding);
    number(&mut bytes, interval.start); number(&mut bytes, interval.height as usize); bytes.extend(header);
    bytes.extend(children[0]); bytes.extend(children[1]); digest(&bytes)
}
fn batch(binding: Hash, interval: Interval, entries: &[SmallCatalogEntry]) -> Hash {
    if entries.is_empty() { return [0; 32]; }
    let mut bytes = Vec::new();
    if entries.len() == 1 {
        let entry = entries[0]; bytes.extend(b"ats-perfect/batch-leaf/v1\0"); bytes.extend(binding);
        for n in [interval.start, interval.height as usize, entry.group.count, entry.group.first, entry.group.last] { number(&mut bytes, n); }
        bytes.extend(entry.key); bytes.extend(entry.group.hash); bytes.extend(entry.last_record);
    } else {
        let mid = entries.len() / 2; bytes.extend(b"ats-perfect/batch-branch/v1\0"); bytes.extend(binding);
        number(&mut bytes, interval.start); number(&mut bytes, interval.height as usize);
        bytes.extend(batch(binding, interval, &entries[..mid])); bytes.extend(batch(binding, interval, &entries[mid..]));
    }
    digest(&bytes)
}
struct Locator { representatives: SelectIndex, inverse: ImplicitInverseIndex }
pub struct Node {
    pub root: Hash, pub label: Option<SharedLabel>, pub entries: Vec<SmallCatalogEntry>,
    pub born: Vec<SmallCatalogEntry>, pub header: Option<PerfectHeader>, pub table: Option<PerfectSlotTable>,
    locator: Option<Locator>,
}
pub struct Oracle { pub context: PerfectContext, pub events: Vec<Event>, pub nodes: BTreeMap<(usize, u32), Node> }
impl Oracle {
    pub fn new(limit: u8, events: Vec<Event>) -> Self {
        Self::for_log([25; 32], limit, events)
    }
    pub fn for_log(log: Hash, limit: u8, events: Vec<Event>) -> Self {
        let context = PerfectContext::new(log, limit).unwrap();
        let mut bytes = b"ats-perfect/archive-profile/v1\0".to_vec(); bytes.extend(log); bytes.extend(256u16.to_be_bytes());
        let mut small = b"ats-small/catalog-profile/v1\0".to_vec(); small.extend(digest(&bytes)); small.push(limit);
        let mut shared = b"ats-shared/chronology-profile/v1\0".to_vec(); shared.extend(digest(&small));
        let binding = digest(&shared); assert_eq!(context.chronology().binding(), binding);
        let mut nodes = BTreeMap::<(usize, u32), Node>::new();
        for end in 1..=events.len() {
            for height in 0..=end.trailing_zeros() {
                let size = 1 << height; let start = end - size; let interval = Interval { start, height };
                let mut histories = BTreeMap::<Hash, Vec<Occurrence>>::new();
                for position in start..end { histories.entry(events[position].key).or_default().push(Occurrence { position, record: events[position].record }); }
                let entries: Vec<_> = histories.iter().map(|(&key, values)| SmallCatalogEntry {
                    key, group: source_group(binding, key, values), last_record: values.last().unwrap().record }).collect();
                let born: Vec<_> = entries.iter().filter(|entry| height > 0 && entry.group.first < start + size / 2 && entry.group.last >= start + size / 2).copied().collect();
                let (mut header, mut table, mut locator) = (None, None, None);
                let (root, label) = if entries.len() == 1 {
                    (entries[0].group.hash, (height > 0).then_some(SharedLabel::SingleKey(entries[0].key)))
                } else {
                    let header_hash = if height == 1 { [0; 32] }
                    else if entries.len() <= usize::from(limit) {
                        let mut bytes = b"ats-small/catalog-header/v1\0".to_vec(); bytes.extend(binding);
                        for value in [start, height as usize, entries.len()] { number(&mut bytes, value); }
                        for entry in &entries {
                            bytes.extend(entry.key); for value in [entry.group.count, entry.group.first, entry.group.last] { number(&mut bytes, value); }
                            bytes.extend(entry.group.hash); bytes.extend(entry.last_record);
                        }
                        digest(&bytes)
                    } else {
                        let counts: Vec<_> = entries.iter().map(|entry| (entry.key, entry.group.count)).collect();
                        for attempt in 0..128 {
                            let mut bytes = b"perfect-protocol-fixture/".to_vec();
                            for n in [start, height as usize, attempt] { number(&mut bytes, n); }
                            table = PerfectSlotTable::attempt(&counts, digest(&bytes)).unwrap().0;
                            if table.is_some() { break; }
                        }
                        let t = table.as_ref().expect("explicit fixture trial cap");
                        let mut first: Vec<_> = entries.iter().map(|entry| entry.group.first - start).collect(); first.sort_unstable();
                        let representatives = SelectIndex::new(size, &first).unwrap();
                        let (inverse, _) = ImplicitInverseIndex::new(entries.len(), height as usize,
                            |i| t.ordinal(&events[start + representatives.select(i)?].key)).unwrap();
                        locator = Some(Locator { representatives, inverse });
                        let value = PerfectHeader { slots: t.root(), births: born.len(), batch: batch(binding, interval, &born) };
                        header = Some(value); header_hash(binding, interval, value)
                    };
                    let children = [nodes[&(start, height - 1)].root, nodes[&(start + size / 2, height - 1)].root];
                    (indexed_root(binding, interval, header_hash, children), Some(SharedLabel::Indexed(header_hash)))
                };
                nodes.insert((start, height), Node { root, label, entries, born, header, table, locator });
            }
        }
        Self { context, events, nodes }
    }
    pub fn node(&self, interval: Interval) -> &Node { &self.nodes[&(interval.start, interval.height)] }
    pub fn root(&self, interval: Interval) -> Hash { self.node(interval).root }
    pub fn children(&self, interval: Interval) -> [Hash; 2] {
        let size = 1 << (interval.height - 1);
        [self.nodes[&(interval.start, interval.height - 1)].root, self.nodes[&(interval.start + size, interval.height - 1)].root]
    }
    pub fn history(&self, start: usize, end: usize, key: Hash) -> Vec<Occurrence> {
        (start..end).filter_map(|position| (self.events[position].key == key).then_some(Occurrence { position, record: self.events[position].record })).collect()
    }
    pub fn checkpoint(&self, count: usize) -> Checkpoint {
        let binding = self.context.chronology().binding();
        let mut bytes = b"ats-counter/peak-empty/v1\0".to_vec(); bytes.extend(binding); let mut folded = digest(&bytes);
        for interval in ranges(0, count) {
            let mut bytes = b"ats-counter/peak-fold/v1\0".to_vec(); bytes.extend(binding);
            number(&mut bytes, interval.start); number(&mut bytes, interval.height as usize);
            bytes.extend(folded); bytes.extend(self.root(interval)); folded = digest(&bytes);
        }
        let mut bytes = b"ats-counter/checkpoint/v2\0".to_vec(); bytes.extend(binding); number(&mut bytes, count); bytes.extend(folded);
        Checkpoint { count, root: digest(&bytes) }
    }
    pub fn path(&self, mut from: Interval, to: Interval) -> Vec<SharedStep> {
        assert!(to.contains(from)); let mut result = Vec::new();
        while from != to {
            let size = 1 << from.height; let start = from.start / (2 * size) * (2 * size);
            let upper = Interval { start, height: from.height + 1 };
            let sibling = Interval { start: if from.start == start { start + size } else { start }, height: from.height };
            result.push(SharedStep { label: self.node(upper).label.unwrap(), sibling: self.root(sibling) }); from = upper;
        }
        result
    }
    pub fn opening(&self, interval: Interval) -> PerfectLargeOpening {
        PerfectLargeOpening { header: self.node(interval).header.unwrap(), children: self.children(interval) }
    }
    fn small(&self, interval: Interval) -> SmallCatalogOpening {
        SmallCatalogOpening { entries: self.node(interval).entries.clone(), children: self.children(interval) }
    }
    fn batch_proof(&self, interval: Interval, key: Hash) -> BatchProof {
        let entries = &self.node(interval).born; let index = entries.iter().position(|entry| entry.key == key).unwrap();
        let (mut lo, mut hi) = (0, entries.len()); let mut siblings = Vec::new();
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if index < mid { siblings.push(batch(self.context.chronology().binding(), interval, &entries[mid..hi])); hi = mid; }
            else { siblings.push(batch(self.context.chronology().binding(), interval, &entries[lo..mid])); lo = mid; }
        }
        siblings.reverse(); BatchProof { index, siblings }
    }
    fn claim(&self, interval: Interval, entry: SmallCatalogEntry) -> PerfectClaim {
        let birth = entry.group.birth().unwrap();
        let certificate = if birth == interval { PerfectGroupCertificate::Local(self.batch_proof(birth, entry.key)) }
        else {
            let node = self.node(birth);
            let witness = if birth.height == 0 { PerfectBirth::Leaf }
            else if node.entries.len() == 1 { PerfectBirth::Dense { children: self.children(birth),
                last_path: self.path(Interval { start: entry.group.last, height: 0 }, birth) } }
            else if node.header.is_none() { PerfectBirth::Small(self.small(birth)) }
            else { PerfectBirth::Large { opening: self.opening(birth), batch: self.batch_proof(birth, entry.key) } };
            PerfectGroupCertificate::Remote { birth: witness, path: self.path(birth, interval) }
        };
        PerfectClaim { group: entry.group, last_record: entry.last_record, certificate }
    }
    pub fn query(&self, interval: Interval, query: Hash, history: bool) -> PerfectQueryProof {
        let node = self.node(interval); let end = interval.end().unwrap();
        if interval.height == 0 { return PerfectQueryProof::Leaf(self.events[interval.start]); }
        if node.entries.len() == 1 {
            let entry = node.entries[0]; let present = entry.key == query;
            return PerfectQueryProof::Dense { key: entry.key, children: self.children(interval),
                occurrences: (present && history).then(|| self.history(interval.start, end, query)),
                latest: (present && !history).then(|| PerfectTailProof { record: entry.last_record,
                    path: self.path(Interval { start: end - 1, height: 0 }, interval) }) };
        }
        if interval.height == 1 { return PerfectQueryProof::Pair(self.events[interval.start..end].try_into().unwrap()); }
        if node.header.is_none() { return PerfectQueryProof::Small { opening: self.small(interval),
            occurrences: history.then(|| self.history(interval.start, end, query)) }; }
        let table = node.table.as_ref().unwrap(); let opening = self.opening(interval); let slot = table.open(&query).unwrap();
        if let Some(&entry) = node.entries.iter().find(|entry| entry.key == query) {
            return PerfectQueryProof::Group { opening, slot, claim: self.claim(interval, entry),
                occurrences: history.then(|| self.history(interval.start, end, query)) };
        }
        if slot.count == 0 { return PerfectQueryProof::Zero { opening, slot }; }
        let locator = node.locator.as_ref().unwrap(); let ordinal = table.ordinal(&query).unwrap();
        let (rank, work) = locator.inverse.invert(ordinal, |i|
            table.ordinal(&self.events[interval.start + locator.representatives.select(i)?].key)).unwrap();
        assert!(work.forward_evaluations <= interval.height as usize);
        let position = interval.start + locator.representatives.select(rank).unwrap(); let event = self.events[position];
        let occupant = PerfectOccupant { position, event, slot: table.open(&event.key).unwrap(),
            path: self.path(Interval { start: position, height: 0 }, interval) };
        PerfectQueryProof::Collision { opening, slot, occupant }
    }
    pub fn history_proof(&self, count: usize, query: Hash) -> PerfectHistoryProof {
        PerfectHistoryProof { roots: ranges(0, count).into_iter().map(|i| self.query(i, query, true)).collect() }
    }
    pub fn summary_proof(&self, count: usize, query: Hash) -> PerfectSummaryProof {
        PerfectSummaryProof { roots: ranges(0, count).into_iter().map(|i| self.query(i, query, false)).collect() }
    }
    pub fn source(&self, count: usize, position: usize) -> SharedSourceProof {
        let cover = ranges(0, count); let leaf = Interval { start: position, height: 0 };
        let ancestor = *cover.iter().find(|i| i.contains(leaf)).unwrap();
        SharedSourceProof { event: self.events[position], inclusion: SharedIntervalProof {
            roots: cover.into_iter().map(|i| self.root(i)).collect(), path: self.path(leaf, ancestor) } }
    }
    pub fn extension(&self, old: usize, new: usize) -> SharedExtensionProof {
        let before = ranges(0, old); let suffix = ranges(old, new); let mut stack = Vec::<Interval>::new(); let mut merge_labels = Vec::new();
        for i in before.iter().chain(&suffix).copied() {
            stack.push(i);
            while stack.len() >= 2 {
                let n = stack.len(); let a = stack[n - 2]; let b = stack[n - 1]; let size = 1 << a.height;
                if a.height != b.height || a.start % (2 * size) != 0 || b.start != a.start + size { break; }
                let parent = Interval { start: a.start, height: a.height + 1 };
                merge_labels.push(self.node(parent).label.unwrap()); stack.truncate(n - 2); stack.push(parent);
            }
        }
        SharedExtensionProof { old_roots: before.into_iter().map(|i| self.root(i)).collect(),
            suffix_roots: suffix.into_iter().map(|i| self.root(i)).collect(), merge_labels }
    }
}
