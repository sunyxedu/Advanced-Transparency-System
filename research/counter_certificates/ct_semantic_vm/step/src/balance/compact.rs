use super::{change, digit, posting_update, read, route, token_domain, Hash, Head, Vector};
use std::io::Read;

#[derive(Clone, Copy)]
pub(super) enum Child<const N: usize> {
    Empty,
    Leaf(Hash, Head),
    Fork {
        level: usize,
        prefix: Hash,
        state: [u8; N],
    },
}

impl<const N: usize> Child<N> {
    pub(super) fn read(input: &mut impl Read) -> Self {
        match read::<1>(input)[0] {
            0 => Self::Empty,
            1 => Self::Leaf(read(input), Head::read_body(input)),
            2 => Self::Fork {
                level: usize::from(u16::from_be_bytes(read(input))),
                prefix: read(input),
                state: read(input),
            },
            _ => panic!("invalid compressed descriptor"),
        }
    }

    pub(super) fn body(self) -> Vec<u8> {
        let mut body = Vec::new();
        match self {
            Self::Empty => body.push(0),
            Self::Leaf(key, head) => {
                body.push(1);
                body.extend_from_slice(&key);
                body.extend_from_slice(&head.encode()[1..]);
            }
            Self::Fork {
                level,
                prefix,
                state,
            } => {
                body.push(2);
                body.extend_from_slice(&(level as u16).to_be_bytes());
                body.extend_from_slice(&prefix);
                body.extend_from_slice(&state);
            }
        }
        body
    }

    fn token(self, bits: u8, level: usize, slot: u32) -> Vector {
        token_domain(b"BRCMP001", bits, level, slot, &self.body())
    }

    pub(super) fn ident(self) -> Option<Hash> {
        match self {
            Self::Empty => None,
            Self::Leaf(key, _) => Some(key),
            Self::Fork { prefix, .. } => Some(prefix),
        }
    }

    pub(super) fn descend(
        self,
        key: Hash,
        bits: u8,
        level: usize,
        depth: usize,
    ) -> Option<(usize, [u8; N])> {
        if let Some(ident) = self.ident() {
            assert_eq!(
                prefix(ident, bits, level + 1, depth),
                prefix(key, bits, level + 1, depth)
            );
        }
        if let Self::Fork {
            level: next,
            prefix: p,
            state,
        } = self
        {
            assert!(level < next && next < depth && prefix(p, bits, next, depth) == p);
            if prefix(key, bits, next, depth) == p {
                return Some((next, state));
            }
        }
        None
    }
}

pub(super) fn prefix(mut key: Hash, bits: u8, level: usize, depth: usize) -> Hash {
    let trailing = (depth - level) * usize::from(bits);
    if trailing >= 256 {
        return [0; 32];
    }
    let end = 32 - trailing / 8;
    key[end..].fill(0);
    key[end - 1] &= 255u8 << (trailing % 8);
    key
}

pub(super) fn divergence(a: Hash, b: Hash, bits: u8, depth: usize) -> usize {
    for i in 0..32 {
        let delta = a[i] ^ b[i];
        if delta != 0 {
            let position = (31 - i) * 8 + 7 - delta.leading_zeros() as usize;
            return depth - 1 - position / usize::from(bits);
        }
    }
    panic!("identical split identifiers")
}

pub(super) fn write_group(
    input: &mut impl Read,
    root: Vector,
    bits: u8,
    base: u32,
    raw: &[Hash],
    group: &super::super::Group,
) -> Vector {
    let depth = 256usize.div_ceil(usize::from(bits));
    let key = route(&group.key);
    let count = usize::from(u16::from_be_bytes(read(input)));
    assert!(count > 0 && count <= depth);
    let mut level = 0;
    let mut balance = root;
    let mut path = Vec::with_capacity(count);
    for i in 0..count {
        let child = Child::read(input);
        path.push((level, balance, child));
        if let Some((next, state)) = child.descend(key, bits, level, depth) {
            assert!(i + 1 < count);
            level = next;
            balance = state;
            continue;
        }
        assert_eq!(i + 1, count);
        break;
    }
    let (_, _, old) = *path.last().unwrap();
    let prior = match old {
        Child::Leaf(k, h) if k == key => Some(h),
        _ => None,
    };
    let head = posting_update(input, prior, base, raw, &group.positions);
    let mut new = Child::Leaf(key, head);
    if let Some(ident) = old.ident().filter(|_| prior.is_none()) {
        let split = divergence(key, ident, bits, depth);
        let limit = match old {
            Child::Fork { level, .. } => level,
            _ => depth,
        };
        assert!(level < split && split < limit);
        let i = digit(&ident, bits, split, depth);
        let j = digit(&key, bits, split, depth);
        let sum = change(
            &[0; 128],
            Child::<128>::Empty.token(bits, split, i),
            old.token(bits, split, i),
        );
        let sum = change(
            &sum,
            Child::<128>::Empty.token(bits, split, j),
            new.token(bits, split, j),
        );
        new = Child::Fork {
            level: split,
            prefix: prefix(key, bits, split, depth),
            state: sum,
        };
    }
    let mut result = root;
    for (level, old_balance, old) in path.into_iter().rev() {
        let j = digit(&key, bits, level, depth);
        result = change(
            &old_balance,
            old.token(bits, level, j),
            new.token(bits, level, j),
        );
        new = Child::Fork {
            level,
            prefix: prefix(key, bits, level, depth),
            state: result,
        };
    }
    result
}
