use super::compact::{divergence, prefix, Child};
use super::{bind, digit, index, read, route, Frontier, Hash, Head, Vector, LIMIT, PAYLOAD};
use crate::Group;
use std::io::Read;

fn hash_parts(parts: &[&[u8]]) -> Hash {
    let size = parts.iter().map(|part| part.len()).sum();
    let mut bytes = Vec::with_capacity(size);
    for part in parts {
        bytes.extend_from_slice(part);
    }
    index::hash(&bytes)
}

#[derive(Clone, Copy)]
struct Row {
    key: Hash,
    position: u64,
    value: Hash,
    leaf: Hash,
}

impl Row {
    fn new(key: Hash, position: u64, value: Hash) -> Self {
        let leaf = hash_parts(&[b"PSROW001", &key, &position.to_be_bytes(), &value]);
        Self {
            key,
            position,
            value,
            leaf,
        }
    }

    fn read(input: &mut impl Read) -> Self {
        Self::new(read(input), u64::from_be_bytes(read(input)), read(input))
    }

    fn order(&self) -> (Hash, u64) {
        (self.key, self.position)
    }
}

#[derive(Clone, Copy)]
struct Queue {
    size: usize,
    stack: Hash,
}

impl Queue {
    fn read(input: &mut impl Read, limit: usize, nil: Hash) -> Self {
        let size = usize::try_from(u64::from_be_bytes(read(input))).unwrap();
        let stack = read(input);
        assert!(size < limit && (size > 0 || stack == nil));
        Self { size, stack }
    }

    fn encode(self) -> [u8; 40] {
        let mut data = [0; 40];
        data[..8].copy_from_slice(&(self.size as u64).to_be_bytes());
        data[8..].copy_from_slice(&self.stack);
        data
    }
}

fn push(stack: Hash, size: usize, root: Hash) -> Hash {
    hash_parts(&[b"PSSTACK1", &stack, &(size as u64).to_be_bytes(), &root])
}

#[derive(Clone, Copy)]
struct Cell {
    queue: Queue,
    target: Hash,
}

impl Cell {
    fn seal(self) -> Hash {
        hash_parts(&[b"PDCELL01", &self.queue.encode(), &self.target])
    }
}

struct Profile {
    bits: u8,
    depth: usize,
    bases: Vec<usize>,
    limit: usize,
    param: Hash,
    nil: Hash,
    empty: Hash,
}

impl Profile {
    fn read(input: &mut impl Read, bits: u8) -> Self {
        let n = read::<1>(input)[0];
        assert!((1..=16).contains(&n));
        let mut limit = 1usize;
        let mut bases = Vec::with_capacity(usize::from(n));
        let mut params = b"PDPARAM1".to_vec();
        params.extend_from_slice(&256u16.to_be_bytes());
        params.extend_from_slice(&[bits, n]);
        for _ in 0..n {
            let base = u32::from_be_bytes(read(input));
            assert!(base >= 2);
            limit = limit.checked_mul(base as usize).unwrap();
            assert!(limit <= 1 << 20);
            bases.push(base as usize);
            params.extend_from_slice(&u64::from(base).to_be_bytes());
        }
        Self {
            bits,
            depth: 256usize.div_ceil(usize::from(bits)),
            bases,
            limit,
            param: index::hash(&params),
            nil: index::hash(b"PSSTACK0"),
            empty: index::hash(b"PDEMPTY0"),
        }
    }

    fn empty_queue(&self) -> Queue {
        Queue {
            size: 0,
            stack: self.nil,
        }
    }

    fn arity(&self, level: usize) -> usize {
        let b = usize::from(self.bits);
        1 << if level == 0 {
            256 - (self.depth - 1) * b
        } else {
            b
        }
    }

    fn append(&self, input: &mut impl Read, queue: &mut Queue, value: Row) -> Option<Vec<Row>> {
        let mut digits = queue.size;
        let mut width = 1;
        let mut runs = Vec::new();
        for &base in &self.bases {
            if digits % base != base - 1 {
                break;
            }
            runs.extend(std::iter::repeat_n(width, base - 1));
            digits /= base;
            width *= base;
        }
        if runs.is_empty() {
            queue.stack = push(queue.stack, 1, value.leaf);
            queue.size += 1;
            return None;
        }
        let rest = read(input);
        let mut stack = rest;
        let mut flat = Vec::with_capacity(width);
        for size in runs.into_iter().rev() {
            let mut frontier = Frontier::default();
            for _ in 0..size {
                let row = Row::read(input);
                frontier.append(row.leaf);
                flat.push(row);
            }
            stack = push(stack, size, frontier.root());
        }
        assert_eq!(stack, queue.stack);
        flat.push(value);
        assert_eq!(flat.len(), width);
        let dispatch = queue.size + 1 == self.limit;
        let mut sorted = Vec::with_capacity(if dispatch { width } else { 0 });
        let mut tree = Frontier::default();
        let mut previous = None;
        for _ in 0..width {
            let i = u32::from_be_bytes(read(input)) as usize;
            let row = flat[i];
            assert!(previous.is_none_or(|k| k < row.order()));
            previous = Some(row.order());
            if dispatch {
                sorted.push(row);
            } else {
                tree.append(row.leaf);
            }
        }
        if dispatch {
            assert!(width == self.limit && rest == self.nil);
            *queue = self.empty_queue();
            Some(sorted)
        } else {
            queue.stack = push(rest, width, tree.root());
            queue.size += 1;
            None
        }
    }

    fn descriptor(&self, child: Child<32>) -> Hash {
        if matches!(child, Child::Empty) {
            self.empty
        } else {
            hash_parts(&[b"PDLOC001", &child.body()])
        }
    }

    fn table(&self, cells: &[Option<Cell>]) -> Hash {
        fn subtree(list: &[(usize, Hash)]) -> Hash {
            if list.len() == 1 {
                return list[0].1;
            }
            let low = list[0].0;
            let high = list.last().unwrap().0;
            let shift = (low ^ high).ilog2();
            let cut = (high >> shift) << shift;
            let i = list.partition_point(|(key, _)| *key < cut);
            hash_parts(&[b"LMFORK01", &subtree(&list[..i]), &subtree(&list[i..])])
        }
        let mut mask = [0u8; 32];
        let mut leaves = Vec::new();
        for (i, cell) in cells.iter().enumerate() {
            if let Some(cell) = cell {
                mask[i / 8] |= 1 << (i % 8);
                leaves.push((i, cell.seal()));
            }
        }
        let Some((last, _)) = leaves.last() else {
            return self.empty;
        };
        let bytes = *last / 8 + 1;
        hash_parts(&[
            b"PDPAGE01",
            &(bytes as u16).to_be_bytes(),
            &mask[..bytes],
            &subtree(&leaves),
        ])
    }

    fn terminal(&self, input: &mut impl Read, key: Hash, old: Child<32>, packet: &[Row]) -> Hash {
        let mut head = match old {
            Child::Leaf(k, head) => {
                assert_eq!(key, k);
                head
            }
            Child::Empty => Head {
                last: 0,
                count: 0,
                posting: PAYLOAD.empty(),
            },
            Child::Fork { .. } => panic!("fork in a terminal packet"),
        };
        for row in packet {
            assert!(row.key == key && row.position >= head.last && row.position < u64::from(LIMIT));
            head.posting = PAYLOAD.append(
                input,
                head.count,
                head.posting,
                bind(row.position, row.value),
            );
            head.count += 1;
            head.last = row.position + 1;
        }
        self.descriptor(Child::Leaf(key, head))
    }

    fn call(
        &self,
        input: &mut impl Read,
        first: usize,
        start: Hash,
        target: Hash,
        packet: &[Row],
    ) -> Hash {
        assert_eq!(packet.len(), self.limit);
        assert!(packet
            .windows(2)
            .all(|pair| pair[0].order() < pair[1].order()));
        let old = Child::<32>::read(input);
        assert_eq!(self.descriptor(old), target);
        let mut lo = packet[0].key;
        let mut hi = packet.last().unwrap().key;
        if let Some(key) = old.ident() {
            lo = lo.min(key);
            hi = hi.max(key);
        }
        assert!(
            prefix(lo, self.bits, first, self.depth) == start
                && prefix(hi, self.bits, first, self.depth) == start
        );
        let mut level = if lo == hi {
            self.depth
        } else {
            divergence(lo, hi, self.bits, self.depth)
        };
        if let Child::Fork {
            level: l,
            prefix: p,
            state,
        } = old
        {
            assert!(
                first <= l
                    && l < self.depth
                    && p == prefix(p, self.bits, l, self.depth)
                    && state != self.empty
            );
            level = level.min(l);
        }
        assert!(level >= first);
        if level == self.depth {
            return self.terminal(input, lo, old, packet);
        }
        let start = prefix(lo, self.bits, level, self.depth);
        let arity = self.arity(level);
        let mut cells = vec![None; arity];
        let count = usize::from(u16::from_be_bytes(read(input)));
        assert!(count <= arity);
        let mut prev = None;
        for _ in 0..count {
            let slot = usize::from(u16::from_be_bytes(read(input)));
            assert!(slot < arity && prev.is_none_or(|i| i < slot));
            let queue = Queue::read(input, self.limit, self.nil);
            let target = read(input);
            assert!(queue.size > 0 || target != self.empty);
            cells[slot] = Some(Cell { queue, target });
            prev = Some(slot);
        }
        match old {
            Child::Fork {
                level: l, state, ..
            } if l == level => assert_eq!(self.table(&cells), state),
            Child::Empty => assert_eq!(count, 0),
            _ => {
                assert_eq!(count, 1);
                let slot = digit(&old.ident().unwrap(), self.bits, level, self.depth) as usize;
                let retained = cells[slot].unwrap();
                assert!(retained.queue.size == 0 && retained.target == target);
            }
        }
        for &row in packet {
            let slot = digit(&row.key, self.bits, level, self.depth) as usize;
            let cell = cells[slot].get_or_insert(Cell {
                queue: self.empty_queue(),
                target: self.empty,
            });
            if let Some(next) = self.append(input, &mut cell.queue, row) {
                let start = prefix(row.key, self.bits, level + 1, self.depth);
                cell.target = self.call(input, level + 1, start, cell.target, &next);
            }
        }
        assert!(cells.iter().filter(|v| v.is_some()).count() >= 2);
        self.descriptor(Child::Fork {
            level,
            prefix: start,
            state: self.table(&cells),
        })
    }
}

pub(super) fn write_batch(
    input: &mut impl Read,
    state: Vector,
    bits: u8,
    base: u32,
    raw: &[Hash],
    groups: &[Group],
) -> Vector {
    let p = Profile::read(input, bits);
    let (mut incoming, mut root) = if base == 0 {
        assert_eq!(state, [0; 128]);
        (p.empty_queue(), p.empty)
    } else {
        assert_eq!(state[..32], p.param);
        assert_eq!(state[104..], [0; 24]);
        let queue = Queue::read(&mut &state[32..72], p.limit, p.nil);
        (queue, state[72..104].try_into().unwrap())
    };
    let mut items = vec![Vec::new(); raw.len()];
    for group in groups {
        let k = route(&group.key);
        for &i in &group.positions {
            items[i].push(k);
        }
    }
    for (i, keys) in items.into_iter().enumerate() {
        for k in keys {
            let row = Row::new(k, u64::from(base) + i as u64, raw[i]);
            if let Some(packet) = p.append(input, &mut incoming, row) {
                root = p.call(input, 0, [0; 32], root, &packet);
            }
        }
    }
    let mut result = [0; 128];
    result[..32].copy_from_slice(&p.param);
    result[32..72].copy_from_slice(&incoming.encode());
    result[72..104].copy_from_slice(&root);
    result
}
