use super::compact::{divergence, prefix, Child};
use super::{digit, index, posting_update, read, route, word, wrapped_digest, Hash, Vector};
use std::io::Read;

type Slot = Child<32>;

struct Domain {
    absent: Hash,
    empty_tail: Hash,
    empty_table: Hash,
    bits: u8,
    depth: usize,
}

fn table(rows: &[(u32, Hash)]) -> Hash {
    let mut data = b"HTTABLE1".to_vec();
    data.extend_from_slice(&(rows.len() as u32).to_be_bytes());
    for (slot, value) in rows {
        data.extend_from_slice(&slot.to_be_bytes());
        data.extend_from_slice(value);
    }
    index::hash(&data)
}

impl Domain {
    fn arity(&self, level: usize) -> usize {
        let width = if level == 0 {
            256 - (self.depth - 1) * usize::from(self.bits)
        } else {
            usize::from(self.bits)
        };
        1 << width
    }

    fn child(&self, desc: Slot) -> Hash {
        if matches!(desc, Child::Empty) {
            return self.absent;
        }
        let mut data = b"HTCHILD1".to_vec();
        data.extend_from_slice(&256u16.to_be_bytes());
        data.push(self.bits);
        data.extend_from_slice(&desc.body());
        index::hash(&data)
    }
}

#[derive(Clone, Copy)]
struct Header {
    occupied: u32,
    base: Hash,
    pending: u32,
    tail: Hash,
}

impl Header {
    fn read(input: &mut impl Read) -> Self {
        Self {
            occupied: u32::from_be_bytes(read(input)),
            base: read(input),
            pending: u32::from_be_bytes(read(input)),
            tail: read(input),
        }
    }

    fn seal(self) -> Hash {
        let mut data = b"HTSTATE1".to_vec();
        data.extend_from_slice(&self.occupied.to_be_bytes());
        data.extend_from_slice(&self.base);
        data.extend_from_slice(&self.pending.to_be_bytes());
        data.extend_from_slice(&self.tail);
        index::hash(&data)
    }
}

#[derive(Clone, Copy)]
struct Event {
    slot: u32,
    old: Hash,
    new: Hash,
}
impl Event {
    fn extend(self, tail: Hash) -> Hash {
        let mut data = b"HTDELTA1".to_vec();
        data.extend_from_slice(&tail);
        data.extend_from_slice(&self.slot.to_be_bytes());
        data.extend_from_slice(&self.old);
        data.extend_from_slice(&self.new);
        index::hash(&data)
    }
}

fn update(
    input: &mut impl Read,
    domain: &Domain,
    level: usize,
    state: Header,
    event: Event,
) -> Header {
    let arity = domain.arity(level);
    assert!(state.occupied as usize <= arity && state.pending < state.occupied.max(1));
    assert!(state.occupied != 0 || state.base == domain.empty_table);
    assert!(state.pending != 0 || state.tail == domain.empty_tail);
    assert!(event.new != domain.absent);
    let tail = event.extend(state.tail);
    if state.pending + 1 < state.occupied.max(1) {
        return Header {
            pending: state.pending + 1,
            tail,
            ..state
        };
    }
    let count = word(input);
    assert!(count <= arity && count <= (state.occupied + state.pending + 1) as usize);
    let mut union = Vec::with_capacity(count);
    let mut base = Vec::new();
    let mut previous = None;
    for _ in 0..count {
        let slot = u32::from_be_bytes(read(input));
        let value = read(input);
        assert!((slot as usize) < arity && previous.is_none_or(|p| p < slot));
        previous = Some(slot);
        if value != domain.absent {
            base.push((slot, value));
        }
        union.push((slot, value));
    }
    assert_eq!(base.len(), state.occupied as usize);
    assert_eq!(table(&base), state.base);
    let mut events = Vec::with_capacity((state.pending + 1) as usize);
    for _ in 0..state.pending {
        events.push(Event {
            slot: u32::from_be_bytes(read(input)),
            old: read(input),
            new: read(input),
        });
    }
    events.push(event);
    let mut actual = domain.empty_tail;
    for e in events {
        let rank = word(input);
        assert_eq!(union[rank], (e.slot, e.old));
        assert_ne!(e.new, domain.absent);
        union[rank].1 = e.new;
        actual = e.extend(actual);
    }
    assert_eq!(actual, tail);
    union.retain(|(_, v)| *v != domain.absent);
    Header {
        occupied: union.len() as u32,
        base: table(&union),
        pending: 0,
        tail: domain.empty_tail,
    }
}

fn write_group(
    input: &mut impl Read,
    domain: &Domain,
    root: Hash,
    base: u32,
    raw: &[Hash],
    group: &super::super::Group,
) -> Hash {
    let bits = domain.bits;
    let depth = domain.depth;
    let key = route(&group.key);
    let count = usize::from(u16::from_be_bytes(read(input)));
    assert!(0 < count && count <= depth);
    let (mut level, mut expected) = (0, root);
    let mut path = Vec::with_capacity(count);
    for i in 0..count {
        let header = Header::read(input);
        assert_eq!(header.seal(), expected);
        let old = Slot::read(input);
        path.push((level, header, old));
        if let Some((next, hash)) = old.descend(key, bits, level, depth) {
            assert!(i + 1 < count);
            level = next;
            expected = hash;
        } else {
            assert_eq!(i + 1, count);
            break;
        }
    }
    let (_, _, old) = *path.last().unwrap();
    let prior = match old {
        Child::Leaf(k, h) if k == key => Some(h),
        _ => None,
    };
    let mut new = Child::Leaf(
        key,
        posting_update(input, prior, base, raw, &group.positions),
    );
    if let Some(other) = old.ident().filter(|_| prior.is_none()) {
        let split = divergence(key, other, bits, depth);
        let limit = match old {
            Child::Fork { level, .. } => level,
            _ => depth,
        };
        assert!(level < split && split < limit);
        let mut entries = [
            (digit(&other, bits, split, depth), domain.child(old)),
            (digit(&key, bits, split, depth), domain.child(new)),
        ];
        entries.sort_by_key(|(j, _)| *j);
        let state = Header {
            occupied: 2,
            base: table(&entries),
            pending: 0,
            tail: domain.empty_tail,
        }
        .seal();
        new = Child::Fork {
            level: split,
            prefix: prefix(key, bits, split, depth),
            state,
        };
    }
    let mut result = root;
    for (level, header, old) in path.into_iter().rev() {
        let event = Event {
            slot: digit(&key, bits, level, depth),
            old: domain.child(old),
            new: domain.child(new),
        };
        result = update(input, domain, level, header, event).seal();
        new = Child::Fork {
            level,
            prefix: prefix(key, bits, level, depth),
            state: result,
        };
    }
    result
}

pub(super) fn write_batch(
    input: &mut impl Read,
    encoded: Vector,
    bits: u8,
    base: u32,
    raw: &[Hash],
    groups: &[super::super::Group],
) -> Vector {
    let domain = Domain {
        bits,
        depth: 256usize.div_ceil(usize::from(bits)),
        absent: index::hash(b"HTEMPTY1"),
        empty_tail: index::hash(b"HTCHAIN1"),
        empty_table: table(&[]),
    };
    let empty = Header {
        occupied: 0,
        base: domain.empty_table,
        pending: 0,
        tail: domain.empty_tail,
    }
    .seal();
    let mut root = if encoded == [0; 128] {
        empty
    } else {
        let hash = encoded[..32].try_into().unwrap();
        assert!(hash != empty && wrapped_digest(hash) == encoded);
        hash
    };
    for group in groups {
        root = write_group(input, &domain, root, base, raw, group);
    }
    if root == empty {
        [0; 128]
    } else {
        wrapped_digest(root)
    }
}
