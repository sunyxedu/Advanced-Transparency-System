mod priority;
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

#[derive(Clone)]
struct Cell {
    queue: Queue,
    target: Hash,
    ready: Vec<Hash>,
    masks: Vec<u64>,
}

impl Cell {
    fn seal(&self) -> Hash {
        if !self.masks.is_empty() {
            assert_eq!(self.masks.len(), self.ready.len() + 1);
            let active = *self.masks.last().unwrap();
            assert_eq!(active == 0, self.queue.size == 0);
            let mut data = b"PDFCELL1".to_vec();
            data.extend_from_slice(&self.queue.encode());
            data.extend_from_slice(&self.target);
            data.extend_from_slice(&(self.ready.len() as u16).to_be_bytes());
            for (root, &mask) in self.ready.iter().zip(&self.masks) {
                assert_ne!(mask, 0);
                data.extend_from_slice(root);
                data.extend_from_slice(&mask.to_be_bytes());
            }
            data.extend_from_slice(&active.to_be_bytes());
            return index::hash(&data);
        }
        if self.ready.is_empty() {
            return hash_parts(&[b"PDCELL01", &self.queue.encode(), &self.target]);
        }
        let mut data = b"PDWAIT01".to_vec();
        data.extend_from_slice(&self.queue.encode());
        data.extend_from_slice(&self.target);
        data.extend_from_slice(&(self.ready.len() as u16).to_be_bytes());
        for root in &self.ready {
            data.extend_from_slice(root);
        }
        index::hash(&data)
    }

    fn mass(&self, limit: usize) -> usize {
        self.queue.size + self.ready.len() * limit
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
    greedy: bool,
    block_root: bool,
    splice: bool,
    fuse: bool,
    filter: Option<[u16; 33]>,
    priority: bool,
    chain: bool,
    segments: bool,
}

impl Profile {
    fn read(input: &mut impl Read, code: u8) -> Self {
        let bits = code & 15;
        let kind = code >> 4;
        let greedy = kind >= 3;
        let block_root = kind >= 5;
        let splice = kind >= 6;
        let fuse = kind >= 7;
        let filtered = kind == 9;
        let priority = kind >= 11;
        let chain = kind >= 13;
        let segments = kind == 14;
        let n = read::<1>(input)[0];
        assert!((1..=16).contains(&n));
        assert!(!chain || n == 1);
        let mut limit = 1usize;
        let mut bases = Vec::with_capacity(usize::from(n));
        let domain = if segments {
            b"PDSEGQ01"
        } else if chain {
            b"PDCHNQ01"
        } else if priority {
            b"PDRCNT01"
        } else if filtered {
            b"PDFILT01"
        } else if splice {
            b"PDSPLCE1"
        } else if block_root {
            b"PDROOTB1"
        } else if greedy {
            b"PDGREED1"
        } else {
            b"PDPARAM1"
        };
        let mut params = domain.to_vec();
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
        let filtered = if priority {
            let flag = read::<1>(input)[0];
            assert!(flag <= 1);
            params.push(flag);
            flag == 1
        } else {
            filtered
        };
        let filter = if filtered {
            let mut a = [0u16; 33];
            for v in &mut a {
                let bytes = read(input);
                *v = u16::from_be_bytes(bytes);
                assert!(*v <= 256);
                params.extend_from_slice(&bytes);
            }
            Some(a)
        } else {
            None
        };
        Self {
            bits,
            depth: 256usize.div_ceil(usize::from(bits)),
            bases,
            limit,
            param: index::hash(&params),
            nil: index::hash(b"PSSTACK0"),
            empty: index::hash(b"PDEMPTY0"),
            greedy,
            block_root,
            splice,
            fuse,
            filter,
            priority,
            chain,
            segments,
        }
    }

    fn empty_queue(&self) -> Queue {
        Queue {
            size: 0,
            stack: self.nil,
        }
    }

    fn mask(&self, rows: &[Row]) -> u64 {
        let a = self.filter.as_ref().unwrap();
        let mut bits = 0;
        let mut previous = None;
        for row in rows {
            if previous == Some(&row.key) {
                continue;
            }
            let sum: u32 = row
                .key
                .iter()
                .zip(a)
                .map(|(&x, &y)| u32::from(x) * u32::from(y))
                .sum();
            bits |= 1u64 << ((sum + u32::from(a[32])) % 257 % 64);
            previous = Some(&row.key);
        }
        bits
    }

    fn classify(&self, cell: &mut Cell, rows: &[Row], immediate: bool) {
        let take = self.limit - cell.queue.size;
        if rows.len() < take {
            *cell.masks.last_mut().unwrap() |= self.mask(rows);
        } else if immediate {
            assert!(cell.ready.is_empty());
            cell.masks[0] = self.mask(&rows[take..]);
        } else {
            *cell.masks.last_mut().unwrap() |= self.mask(&rows[..take]);
            cell.masks.push(self.mask(&rows[take..]));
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
        let mut flat = self.open_runs(input, runs.into_iter().rev(), rest, queue.stack, width);
        flat.push(value);
        assert_eq!(flat.len(), width);
        let dispatch = queue.size + 1 == self.limit;
        let (sorted, tree) = self.ordered(input, &flat, dispatch);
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

    fn open_runs(
        &self,
        input: &mut impl Read,
        sizes: impl Iterator<Item = usize>,
        mut stack: Hash,
        root: Hash,
        capacity: usize,
    ) -> Vec<Row> {
        let mut flat = Vec::with_capacity(capacity);
        for size in sizes {
            let mut frontier = Frontier::default();
            for _ in 0..size {
                let row = Row::read(input);
                frontier.append(row.leaf);
                flat.push(row);
            }
            stack = push(stack, size, frontier.root());
        }
        assert_eq!(stack, root);
        flat
    }

    fn ordered(&self, input: &mut impl Read, flat: &[Row], dispatch: bool) -> (Vec<Row>, Frontier) {
        let mut sorted = Vec::with_capacity(if dispatch { flat.len() } else { 0 });
        let mut tree = Frontier::default();
        let mut previous = None;
        for _ in 0..flat.len() {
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
        (sorted, tree)
    }

    fn release(&self, input: &mut impl Read, root: Hash) -> Vec<Row> {
        if self.chain {
            return self.fragments(
                input,
                Queue {
                    size: self.limit,
                    stack: root,
                },
            );
        }
        let mut sizes = Vec::new();
        let mut width = 1;
        for &base in &self.bases {
            sizes.extend(std::iter::repeat_n(width, base - 1));
            width *= base;
        }
        let sizes = sizes.into_iter().rev().chain(std::iter::once(1));
        let flat = self.open_runs(input, sizes, self.nil, root, self.limit);
        assert_eq!(flat.len(), self.limit);
        self.ordered(input, &flat, true).0
    }

    fn pieces(&self, mut size: usize) -> Vec<usize> {
        let mut pieces = Vec::new();
        let mut width = 1;
        for &base in &self.bases {
            pieces.extend(std::iter::repeat_n(width, size % base));
            size /= base;
            if size == 0 {
                break;
            }
            width *= base;
        }
        pieces.reverse();
        pieces
    }

    fn splice_rows(&self, input: &mut impl Read, queue: &mut Queue, fragment: &[Row]) {
        if fragment.is_empty() {
            return;
        }
        let end = queue.size + fragment.len();
        assert!(end < self.limit);
        let (mut lo, mut hi) = (queue.size, end);
        let (mut unit, mut largest) = (1, 1);
        for &base in &self.bases {
            if lo % base != hi % base {
                largest = unit;
            }
            lo /= base;
            hi /= base;
            if hi == 0 {
                break;
            }
            unit *= base;
        }
        let old = queue.size % largest;
        let total = fragment.len() + old;
        let mut output = vec![largest; total / largest];
        output.extend(self.pieces(total % largest));
        let mut used = 0;
        let mut start = 0;
        if old != 0 {
            let rest = read(input);
            let mut combined = self.open_runs(
                input,
                self.pieces(old).into_iter(),
                rest,
                queue.stack,
                largest,
            );
            assert_eq!(combined.len(), old);
            used = largest - old;
            combined.extend_from_slice(&fragment[..used]);
            let tree = self.ordered(input, &combined, false).1;
            queue.stack = push(rest, largest, tree.root());
            start = 1;
        }
        for &size in &output[start..] {
            let mut tree = Frontier::default();
            for row in &fragment[used..used + size] {
                tree.append(row.leaf);
            }
            queue.stack = push(queue.stack, size, tree.root());
            used += size;
        }
        assert_eq!(used, fragment.len());
        queue.size = end;
    }

    fn chain_append(queue: &mut Queue, rows: &[Row]) {
        if rows.is_empty() {
            return;
        }
        let mut data = Vec::with_capacity(44 + 72 * rows.len());
        data.extend_from_slice(b"PDFRAG01");
        data.extend_from_slice(&queue.stack);
        data.extend_from_slice(&(rows.len() as u32).to_be_bytes());
        for row in rows {
            data.extend_from_slice(&row.key);
            data.extend_from_slice(&row.position.to_be_bytes());
            data.extend_from_slice(&row.value);
        }
        queue.size += rows.len();
        queue.stack = index::hash(&data);
    }

    fn fragments(&self, input: &mut impl Read, end: Queue) -> Vec<Row> {
        let mut queue = self.empty_queue();
        let mut flat = Vec::with_capacity(end.size);
        let mut groups = 0;
        while queue.size < end.size {
            let n = u32::from_be_bytes(read(input)) as usize;
            assert!(n > 0 && n <= end.size - queue.size);
            let first = flat.len();
            for _ in 0..n {
                flat.push(Row {
                    key: read(input),
                    position: u64::from_be_bytes(read(input)),
                    value: read(input),
                    leaf: [0; 32],
                });
            }
            let part = &flat[first..];
            assert!(part.windows(2).all(|p| p[0].order() < p[1].order()));
            Self::chain_append(&mut queue, part);
            groups += 1;
        }
        assert_eq!(queue.stack, end.stack);
        if groups <= 1 {
            flat
        } else {
            self.ordered(input, &flat, true).0
        }
    }

    fn residual(&self, input: &mut impl Read, queue: &mut Queue, rows: &[Row]) {
        if self.chain {
            Self::chain_append(queue, rows);
        } else {
            self.splice_rows(input, queue, rows);
        }
    }

    fn add_fragment(&self, input: &mut impl Read, cell: &mut Cell, rows: &[Row]) {
        if self.chain {
            let take = rows.len().min(self.limit - cell.queue.size);
            Self::chain_append(&mut cell.queue, &rows[..take]);
            if cell.queue.size == self.limit {
                cell.ready.push(cell.queue.stack);
                cell.queue = self.empty_queue();
                Self::chain_append(&mut cell.queue, &rows[take..]);
            }
            return;
        }
        let first = rows.len().min(self.limit - 1 - cell.queue.size);
        self.splice_rows(input, &mut cell.queue, &rows[..first]);
        if first < rows.len() {
            cell.ready.push(push(cell.queue.stack, 1, rows[first].leaf));
            cell.queue = self.empty_queue();
            self.splice_rows(input, &mut cell.queue, &rows[first + 1..]);
        }
    }

    fn check_load(&self, cells: &[Option<Cell>]) {
        let mass: usize = cells
            .iter()
            .flatten()
            .map(|cell| cell.mass(self.limit))
            .sum();
        assert!(
            (self.block_root || mass % self.limit == 0) && mass <= cells.len() * (self.limit - 1)
        );
        assert!(cells
            .iter()
            .flatten()
            .all(|cell| cell.ready.len() <= cells.len().ilog2() as usize + 1));
    }

    fn direct(&self, input: &mut impl Read, queue: Queue, new: &[Row]) -> Vec<Row> {
        let old = if self.chain {
            self.fragments(input, queue)
        } else {
            let spans = self.pieces(queue.size);
            let several = spans.len() > 1;
            let flat = self.open_runs(input, spans.into_iter(), self.nil, queue.stack, queue.size);
            if several {
                self.ordered(input, &flat, true).0
            } else {
                assert!(flat.windows(2).all(|p| p[0].order() < p[1].order()));
                flat
            }
        };
        assert_eq!(old.len() + new.len(), self.limit);
        let mut out = Vec::with_capacity(self.limit);
        let (mut a, mut b) = (0, 0);
        while a < old.len() && b < new.len() {
            match old[a].order().cmp(&new[b].order()) {
                std::cmp::Ordering::Less => {
                    out.push(old[a]);
                    a += 1;
                }
                std::cmp::Ordering::Greater => {
                    out.push(new[b]);
                    b += 1;
                }
                std::cmp::Ordering::Equal => panic!("duplicate direct packet row"),
            }
        }
        out.extend_from_slice(&old[a..]);
        out.extend_from_slice(&new[b..]);
        out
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
            assert!(
                row.key == key
                    && row.position >= head.last
                    && (row.position >> u32::from(self.segments)) < u64::from(LIMIT)
            );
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

    fn read_cell(&self, input: &mut impl Read, arity: usize) -> Cell {
        let queue = Queue::read(input, self.limit, self.nil);
        let target = read(input);
        let ready: Vec<Hash> = if self.greedy {
            let n = usize::from(u16::from_be_bytes(read(input)));
            assert!(
                n <= if self.priority {
                    2 * (arity.ilog2() as usize + 1) + 1
                } else {
                    arity.ilog2() as usize + 1
                }
            );
            (0..n).map(|_| read(input)).collect()
        } else {
            Vec::new()
        };
        assert!(queue.size > 0 || !ready.is_empty() || target != self.empty);
        let masks = if self.filter.is_some() {
            (0..=ready.len())
                .map(|_| u64::from_be_bytes(read(input)))
                .collect()
        } else {
            Vec::new()
        };
        Cell {
            queue,
            target,
            ready,
            masks,
        }
    }

    fn full_page(
        &self,
        input: &mut impl Read,
        arity: usize,
        level: usize,
        old: Child<32>,
        target: Hash,
    ) -> Vec<Option<Cell>> {
        let mut cells = vec![None; arity];
        let count = usize::from(u16::from_be_bytes(read(input)));
        assert!(count <= arity);
        let mut prev = None;
        for _ in 0..count {
            let slot = usize::from(u16::from_be_bytes(read(input)));
            assert!(slot < arity && prev.is_none_or(|i| i < slot));
            cells[slot] = Some(self.read_cell(input, arity));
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
                let retained = cells[slot].as_ref().unwrap();
                assert!(
                    retained.queue.size == 0
                        && retained.ready.is_empty()
                        && (self.filter.is_none() || retained.masks == [0])
                        && retained.target == target
                );
            }
        }
        if self.greedy {
            self.check_load(&cells);
        }
        cells
    }

    fn call(
        &self,
        input: &mut impl Read,
        first: usize,
        start: Hash,
        target: Hash,
        packet: &[Row],
    ) -> Hash {
        assert!(
            packet.len() == self.limit
                || (self.block_root
                    && first == 0
                    && !packet.is_empty()
                    && packet.len() < self.limit)
        );
        if !self.fuse {
            assert!(packet
                .windows(2)
                .all(|pair| pair[0].order() < pair[1].order()));
        }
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
        let (mut cells, cut) = if self.priority {
            let (cells, proof) = priority::Proof::begin(self, input, level, old, target, packet);
            (cells, Some(proof))
        } else {
            (self.full_page(input, arity, level, old, target), None)
        };
        let one_slot = digit(&packet[0].key, self.bits, level, self.depth)
            == digit(&packet.last().unwrap().key, self.bits, level, self.depth);
        let selected = if let Some(proof) = cut.as_ref() {
            proof.chosen
        } else if self.fuse {
            let mut masses: Vec<_> = cells
                .iter()
                .map(|c| c.as_ref().map_or(0, |v| v.mass(self.limit)))
                .collect();
            if one_slot {
                masses[digit(&packet[0].key, self.bits, level, self.depth) as usize] +=
                    packet.len();
            } else {
                for row in packet {
                    masses[digit(&row.key, self.bits, level, self.depth) as usize] += 1;
                }
            }
            masses
                .iter()
                .enumerate()
                .filter(|(_, mass)| **mass >= self.limit)
                .max_by_key(|(slot, mass)| (**mass, std::cmp::Reverse(*slot)))
                .map(|(slot, _)| slot)
        } else {
            None
        };
        let mut combined = None;
        let mut i = 0;
        while i < packet.len() {
            let row = packet[i];
            let slot = digit(&row.key, self.bits, level, self.depth) as usize;
            let cell = cells[slot].get_or_insert_with(|| Cell {
                queue: self.empty_queue(),
                target: self.empty,
                ready: Vec::new(),
                masks: if self.filter.is_some() {
                    vec![0]
                } else {
                    Vec::new()
                },
            });
            if self.splice {
                let start = i;
                i += 1;
                if self.fuse && one_slot {
                    i = packet.len();
                } else {
                    while i < packet.len()
                        && digit(&packet[i].key, self.bits, level, self.depth) as usize == slot
                    {
                        i += 1;
                    }
                }
                let immediate = Some(slot) == selected && cell.ready.is_empty();
                if self.filter.is_some() {
                    self.classify(cell, &packet[start..i], immediate);
                }
                if immediate {
                    let cut = start + self.limit - cell.queue.size;
                    assert!(cut <= i);
                    combined = Some((cell.queue, &packet[start..cut]));
                    cell.queue = self.empty_queue();
                    self.residual(input, &mut cell.queue, &packet[cut..i]);
                } else {
                    self.add_fragment(input, cell, &packet[start..i]);
                }
                continue;
            }
            i += 1;
            if self.greedy && cell.queue.size + 1 == self.limit {
                cell.ready.push(push(cell.queue.stack, 1, row.leaf));
                cell.queue = self.empty_queue();
                continue;
            }
            if let Some(next) = self.append(input, &mut cell.queue, row) {
                assert!(!self.greedy);
                let start = prefix(row.key, self.bits, level + 1, self.depth);
                cell.target = self.call(input, level + 1, start, cell.target, &next);
            }
        }
        if self.greedy {
            let chosen = if self.fuse {
                selected
            } else {
                cells
                    .iter()
                    .enumerate()
                    .filter_map(|(i, cell)| cell.as_ref().map(|c| (i, c)))
                    .filter(|(_, cell)| !cell.ready.is_empty())
                    .max_by_key(|(i, cell)| (cell.mass(self.limit), std::cmp::Reverse(*i)))
                    .map(|(i, _)| i)
            };
            if let Some(slot) = chosen {
                let cell = cells[slot].as_mut().unwrap();
                let owned;
                let packet = match combined {
                    Some((queue, part)) if queue.size == 0 => {
                        assert_eq!(queue.stack, self.nil);
                        part
                    }
                    Some((queue, part)) => {
                        owned = self.direct(input, queue, part);
                        owned.as_slice()
                    }
                    None => {
                        if self.filter.is_some() {
                            cell.masks.remove(0);
                        }
                        owned = self.release(input, cell.ready.remove(0));
                        owned.as_slice()
                    }
                };
                assert_eq!(prefix(packet[0].key, self.bits, level, self.depth), start);
                assert_eq!(
                    digit(&packet[0].key, self.bits, level, self.depth) as usize,
                    slot
                );
                let child_start = prefix(packet[0].key, self.bits, level + 1, self.depth);
                cell.target = self.call(input, level + 1, child_start, cell.target, packet);
            }
            if !self.priority {
                self.check_load(&cells);
            }
        }
        let table = if let Some(proof) = cut {
            proof.finish(self, &cells)
        } else {
            assert!(cells.iter().filter(|v| v.is_some()).count() >= 2);
            self.table(&cells)
        };
        self.descriptor(Child::Fork {
            level,
            prefix: start,
            state: table,
        })
    }
}

pub(super) fn write_batch(
    input: &mut impl Read,
    state: Vector,
    code: u8,
    base: u32,
    raw: &[Hash],
    groups: &[Group],
) -> Vector {
    let p = Profile::read(input, code);
    let (mut incoming, mut root) = if base == 0 {
        assert_eq!(state, [0; 128]);
        (p.empty_queue(), p.empty)
    } else {
        assert_eq!(state[..32], p.param);
        assert_eq!(state[104..], [0; 24]);
        let queue = Queue::read(&mut &state[32..72], p.limit, p.nil);
        (queue, state[72..104].try_into().unwrap())
    };
    if p.block_root {
        assert!(incoming.size == 0 && incoming.stack == p.nil);
    }
    let mut staged = Vec::new();
    if p.segments {
        for group in groups {
            let (position, value) = super::segment_marker(base, raw, &group.positions);
            staged.push(Row {
                key: route(&group.key),
                position,
                value,
                leaf: [0; 32],
            });
            if staged.len() == p.limit {
                let packet = p.ordered(input, &staged, true).0;
                root = p.call(input, 0, [0; 32], root, &packet);
                staged.clear();
            }
        }
    } else {
        let mut items = vec![Vec::new(); raw.len()];
        for group in groups {
            let k = route(&group.key);
            for &i in &group.positions {
                items[i].push(k);
            }
        }
        for (i, keys) in items.into_iter().enumerate() {
            for k in keys {
                let pos = u64::from(base) + i as u64;
                let row = if p.chain {
                    Row {
                        key: k,
                        position: pos,
                        value: raw[i],
                        leaf: [0; 32],
                    }
                } else {
                    Row::new(k, pos, raw[i])
                };
                if p.block_root {
                    staged.push(row);
                    if staged.len() == p.limit {
                        let packet = p.ordered(input, &staged, true).0;
                        root = p.call(input, 0, [0; 32], root, &packet);
                        staged.clear();
                    }
                } else if let Some(packet) = p.append(input, &mut incoming, row) {
                    root = p.call(input, 0, [0; 32], root, &packet);
                }
            }
        }
    }
    if !staged.is_empty() {
        let packet = p.ordered(input, &staged, true).0;
        root = p.call(input, 0, [0; 32], root, &packet);
    }
    let mut result = [0; 128];
    result[..32].copy_from_slice(&p.param);
    result[32..72].copy_from_slice(&incoming.encode());
    result[72..104].copy_from_slice(&root);
    result
}
