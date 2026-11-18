use super::{digit, index, posting_update, read, route, token_domain, Hash, Head, Vector};
use std::io::Read;

#[derive(Clone, Copy)]
struct Cell {
    serial: u64,
    balance: Vector,
    residual: Vector,
}

#[derive(Clone, Copy)]
enum Descriptor {
    Empty,
    Node(Cell),
    Leaf(Head),
}

impl Descriptor {
    fn read(input: &mut impl Read, leaf: bool, arity: u64) -> Self {
        match read::<1>(input)[0] {
            0 => Self::Empty,
            1 if leaf => Self::Leaf(Head::read_body(input)),
            2 if !leaf => {
                let serial = u64::from_be_bytes(read(input));
                assert!(serial < 4 * arity);
                Self::Node(Cell {
                    serial,
                    balance: read(input),
                    residual: read(input),
                })
            }
            _ => panic!("unexpected swept descriptor type"),
        }
    }

    fn body(self) -> Vec<u8> {
        match self {
            Self::Empty => vec![0],
            Self::Leaf(head) => head.encode().to_vec(),
            Self::Node(cell) => {
                let mut out = Vec::with_capacity(265);
                out.push(2);
                out.extend_from_slice(&cell.serial.to_be_bytes());
                out.extend_from_slice(&cell.balance);
                out.extend_from_slice(&cell.residual);
                out
            }
        }
    }

    fn token(self, bits: u8, level: usize, slot: u32) -> Vector {
        token_domain(b"BRSWP001", bits, level, slot, &self.body())
    }

    fn seal(self, bits: u8) -> Vector {
        let mut out = [0; 128];
        match self {
            Self::Empty => {}
            Self::Node(_) => {
                let mut input = b"BRSROOT1".to_vec();
                input.push(bits);
                input.extend_from_slice(&self.body());
                out[..32].copy_from_slice(&index::hash(&input));
            }
            Self::Leaf(_) => panic!("leaf at source root"),
        }
        out
    }
}

// The sweep profile uses 64 lanes modulo 2^16. The unbounded-history profile
// uses a different token domain and 16 lanes modulo 2^64.
fn change(before: Vector, old: Vector, new: Vector) -> Vector {
    let mut out = before;
    for i in (0..128).step_by(2) {
        let read_limb = |v: &Vector| u16::from_le_bytes([v[i], v[i + 1]]);
        let value = read_limb(&before)
            .wrapping_sub(read_limb(&old))
            .wrapping_add(read_limb(&new));
        out[i..i + 2].copy_from_slice(&value.to_le_bytes());
    }
    out
}

fn root_arity(bits: u8) -> u64 {
    let width = usize::from(bits);
    1u64 << (256 - (256usize.div_ceil(width) - 1) * width)
}

fn write_group(
    input: &mut impl Read,
    root: Descriptor,
    bits: u8,
    base: u32,
    raw: &[Hash],
    group: &super::super::Group,
) -> Descriptor {
    let depth = 256usize.div_ceil(usize::from(bits));
    let arity = 1u64 << bits;
    let key = route(&group.key);
    let mut before = Vec::with_capacity(depth + 1);
    let mut audit = Vec::with_capacity(depth);
    before.push(root);
    for level in 0..depth {
        before.push(Descriptor::read(input, level + 1 == depth, arity));
        audit.push(Descriptor::read(input, level + 1 == depth, arity));
    }
    let head = match before[depth] {
        Descriptor::Empty => None,
        Descriptor::Leaf(head) => Some(head),
        _ => panic!("expected terminal posting"),
    };
    let mut new = Descriptor::Leaf(posting_update(input, head, base, raw, &group.positions));
    for level in (0..depth).rev() {
        let arity = if level == 0 { root_arity(bits) } else { arity };
        let cell = match before[level] {
            Descriptor::Empty => Cell {
                serial: 0,
                balance: [0; 128],
                residual: [0; 128],
            },
            Descriptor::Node(cell) => cell,
            _ => panic!("expected interior sweep state"),
        };
        let j = digit(&key, bits, level, depth);
        let balance = change(
            cell.balance,
            before[level + 1].token(bits, level, j),
            new.token(bits, level, j),
        );
        let cursor = cell.serial % arity;
        let mut residual = cell.residual;
        if !matches!(audit[level], Descriptor::Empty) {
            residual = change(
                residual,
                audit[level].token(bits, level, cursor as u32),
                Descriptor::Empty.token(bits, level, cursor as u32),
            );
        }
        if cursor + 1 == arity {
            assert_eq!(residual, [0; 128]);
            residual = balance;
        }
        new = Descriptor::Node(Cell {
            serial: (cell.serial + 1) % (4 * arity),
            balance,
            residual,
        });
    }
    new
}

pub(super) fn write_batch(
    input: &mut impl Read,
    expected: Vector,
    bits: u8,
    base: u32,
    raw: &[Hash],
    groups: &[super::super::Group],
) -> Vector {
    let mut root = Descriptor::read(input, false, root_arity(bits));
    assert_eq!(root.seal(bits), expected);
    for group in groups {
        root = write_group(input, root, bits, base, raw, group);
    }
    root.seal(bits)
}
