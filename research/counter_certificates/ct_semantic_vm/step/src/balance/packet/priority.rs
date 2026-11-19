use super::{digit, hash_parts, read, Cell, Child, Hash, Profile, Row};
use std::io::Read;

fn bits(n: usize) -> usize {
    (usize::BITS - n.leading_zeros()) as usize
}

fn number(input: &mut impl Read, max_bits: usize) -> Vec<u8> {
    let n = usize::from(u16::from_be_bytes(read(input)));
    assert!(n <= max_bits.div_ceil(8));
    let mut raw = vec![0; n];
    input.read_exact(&mut raw).unwrap();
    assert!(n == 0 || raw[n - 1] != 0);
    if n > 0 && 8 * n > max_bits {
        assert!(raw[n - 1] < (1 << (max_bits % 8)));
    }
    raw
}

fn extract(bytes: &[u8], offset: usize, width: usize) -> usize {
    let byte = offset / 8;
    let low = usize::from(*bytes.get(byte).unwrap_or(&0));
    let high = usize::from(*bytes.get(byte + 1).unwrap_or(&0));
    ((low | (high << 8)) >> (offset % 8)) & ((1 << width) - 1)
}

fn encoding(values: impl Iterator<Item = usize>, width: usize) -> Vec<u8> {
    let mut out = vec![0u8; 2];
    for (i, value) in values.enumerate() {
        if value == 0 {
            continue;
        }
        assert!(value < 1 << width);
        let at = i * width;
        let index = 2 + at / 8;
        let word = value << (at % 8);
        let len = if word > 255 { index + 2 } else { index + 1 };
        out.resize(out.len().max(len), 0);
        out[index] |= word as u8;
        if word > 255 {
            out[index + 1] |= (word >> 8) as u8;
        }
    }
    let size = (out.len() - 2) as u16;
    out[..2].copy_from_slice(&size.to_be_bytes());
    out
}

fn page(p: &Profile, mask: &[bool], counts: &[usize], tree: Option<Hash>) -> Hash {
    let width = bits(2 * bits(mask.len()) + 3) + 1;
    let Some(top) = tree else {
        assert!(mask.iter().all(|v| !*v) && counts.iter().all(|&v| v == 0));
        return p.empty;
    };
    let bitmap = encoding(mask.iter().map(|&v| usize::from(v)), 1);
    let fields = encoding(counts.iter().copied(), width);
    hash_parts(&[b"PDSLOTS1", &bitmap, &fields, &top])
}

fn combine(left: Option<Hash>, right: Option<Hash>) -> Option<Hash> {
    match (left, right) {
        (Some(a), Some(b)) => Some(hash_parts(&[b"LMFORK01", &a, &b])),
        (a, b) => a.or(b),
    }
}

struct Atom {
    slot: usize,
    edited: bool,
    old: Option<Hash>,
    new: Option<Hash>,
}

fn fold(atoms: &[Atom], hidden: &mut impl Iterator<Item = Hash>) -> (Option<Hash>, Option<Hash>) {
    if !atoms.iter().any(|v| v.edited) {
        let value = Some(hidden.next().expect("missing shared packet sibling"));
        return (value, value);
    }
    if atoms.len() == 1 {
        return (atoms[0].old, atoms[0].new);
    }
    let hi = atoms.last().unwrap().slot;
    let shift = (hi ^ atoms[0].slot).ilog2();
    let cut = (hi >> shift) << shift;
    let i = atoms.partition_point(|v| v.slot < cut);
    let (a, b) = fold(&atoms[..i], hidden);
    let (c, d) = fold(&atoms[i..], hidden);
    (combine(a, c), combine(b, d))
}

pub(super) struct Proof {
    pub(super) chosen: Option<usize>,
    old_mask: Vec<bool>,
    old_counts: Vec<usize>,
    new_counts: Vec<usize>,
    edited: Vec<bool>,
    old_hashes: Vec<Option<Hash>>,
    siblings: Vec<Hash>,
    expected: Hash,
}

impl Proof {
    pub(super) fn begin(
        p: &Profile,
        input: &mut impl Read,
        level: usize,
        old: Child<32>,
        target: Hash,
        packet: &[Row],
    ) -> (Vec<Option<Cell>>, Self) {
        let arity = p.arity(level);
        let stride = bits(2 * bits(arity) + 3) + 1;
        let bm = number(input, arity);
        let packed = number(input, arity * stride);
        let raw_choice = usize::from(u16::from_be_bytes(read(input)));
        assert!(raw_choice == 65535 || raw_choice < arity);
        let chosen = (raw_choice != 65535).then_some(raw_choice);
        let old_mask: Vec<_> = (0..arity).map(|i| extract(&bm, i, 1) != 0).collect();
        let old_counts: Vec<_> = (0..arity)
            .map(|i| extract(&packed, i * stride, stride))
            .collect();
        let mut arrivals = vec![0; arity];
        let first = digit(&packet[0].key, p.bits, level, p.depth) as usize;
        if first == digit(&packet.last().unwrap().key, p.bits, level, p.depth) as usize {
            arrivals[first] = packet.len();
        } else {
            for row in packet {
                arrivals[digit(&row.key, p.bits, level, p.depth) as usize] += 1;
            }
        }
        let mut cells = vec![None; arity];
        let mut edited = vec![false; arity];
        let mut old_hashes = vec![None; arity];
        let mut new_counts = old_counts.clone();
        let mut fresh = None;
        for slot in 0..arity {
            assert!(
                old_counts[slot] <= 2 * bits(arity) + 1
                    && (old_mask[slot] || old_counts[slot] == 0)
            );
            edited[slot] = arrivals[slot] > 0 || Some(slot) == chosen;
            if !edited[slot] {
                continue;
            }
            let size = if old_mask[slot] {
                let cell = p.read_cell(input, arity);
                assert_eq!(old_counts[slot], cell.ready.len());
                let size = cell.queue.size;
                old_hashes[slot] = Some(cell.seal());
                cells[slot] = Some(cell);
                size
            } else {
                0
            };
            if size + arrivals[slot] >= p.limit {
                new_counts[slot] += 1;
                if old_counts[slot] == 0 && fresh.is_none_or(|v| (size, slot) < v) {
                    fresh = Some((size, slot));
                }
            }
        }
        let max = *new_counts.iter().max().unwrap();
        let expected_choice = if max == 0 {
            None
        } else if max == 1 && fresh.is_some() {
            fresh.map(|(_, slot)| slot)
        } else {
            new_counts.iter().position(|&v| v == max)
        };
        assert_eq!(expected_choice, chosen);
        if let Some(s) = chosen {
            new_counts[s] -= 1;
        }
        let n = usize::from(u16::from_be_bytes(read(input)));
        assert!(n <= arity);
        let siblings = (0..n).map(|_| read(input)).collect();
        let expected = match old {
            Child::Fork {
                level: l, state, ..
            } if l == level => state,
            Child::Empty => p.empty,
            _ => {
                let mut mask = vec![false; arity];
                mask[digit(&old.ident().unwrap(), p.bits, level, p.depth) as usize] = true;
                let cell = Cell {
                    queue: p.empty_queue(),
                    target,
                    ready: Vec::new(),
                    masks: if p.filter.is_some() { vec![0] } else { vec![] },
                };
                page(p, &mask, &vec![0; arity], Some(cell.seal()))
            }
        };
        (
            cells,
            Self {
                chosen,
                old_mask,
                old_counts,
                new_counts,
                edited,
                old_hashes,
                siblings,
                expected,
            },
        )
    }

    pub(super) fn finish(self, p: &Profile, cells: &[Option<Cell>]) -> Hash {
        let arity = cells.len();
        let mut new_mask = self.old_mask.clone();
        let mut atoms = Vec::new();
        for slot in 0..arity {
            let edit = self.edited[slot];
            if !edit && !self.old_mask[slot] {
                continue;
            }
            let new = if edit {
                let cell = cells[slot].as_ref().unwrap();
                assert_eq!(cell.ready.len(), self.new_counts[slot]);
                assert!(cell.ready.len() <= 2 * bits(arity) + 1);
                assert!(cell.target != p.empty || cell.mass(p.limit) > 0);
                new_mask[slot] = true;
                Some(cell.seal())
            } else {
                None
            };
            atoms.push(Atom {
                slot,
                edited: edit,
                old: self.old_hashes[slot],
                new,
            });
        }
        assert!(new_mask.iter().filter(|v| **v).count() >= 2);
        let mut hidden = self.siblings.into_iter();
        let (before, after) = fold(&atoms, &mut hidden);
        assert!(hidden.next().is_none());
        assert_eq!(
            page(p, &self.old_mask, &self.old_counts, before),
            self.expected
        );
        page(p, &new_mask, &self.new_counts, after)
    }
}
