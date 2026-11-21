use super::wire::{h, hash, Hash, Input};

fn right(key: &Hash, bit: u8) -> bool {
    key[usize::from(bit) / 8] & (128 >> (bit % 8)) != 0
}

fn lift(key: &Hash, bit: u8, current: Hash, sibling: Hash) -> Hash {
    let (a, b) = if right(key, bit) {
        (sibling, current)
    } else {
        (current, sibling)
    };
    h(b"BMFORK01", &[&[bit], &a, &b])
}

pub(super) fn leaf(scope: &Hash, key: &Hash, pos: u64) -> Hash {
    let value = h(b"BRborn01", &[scope, key, &pos.to_be_bytes()]);
    h(
        b"BMLEAF01",
        &[
            key,
            &pos.checked_add(1).unwrap().to_be_bytes(),
            &1u64.to_be_bytes(),
            &value,
        ],
    )
}

pub fn insert(scope: &Hash, root: Hash, key: &Hash, pos: u64, wire: &[u8]) -> Hash {
    let mut r = Input(wire);
    let add = leaf(scope, key, pos);
    match r.byte() {
        0 => {
            r.done();
            assert_eq!(root, hash(b"BMEMPTY1"));
            return add;
        }
        1 => (),
        _ => panic!("already registered key or invalid gap"),
    }
    let other = r.hash();
    let difference = key
        .iter()
        .zip(other.iter())
        .enumerate()
        .find(|(_, (a, b))| a != b)
        .unwrap();
    let split =
        (8 * difference.0 + (difference.1 .0 ^ difference.1 .1).leading_zeros() as usize) as u8;
    let mut old = leaf(scope, &other, r.u64());
    let n = u16::from_be_bytes(r.take(2).try_into().unwrap()) as usize;
    assert!(n <= 256 && r.0.len() == 33 * n);
    let mut path = Vec::with_capacity(n);
    for _ in 0..n {
        let b = r.byte();
        assert!(path.last().is_none_or(|&(prev, _)| prev < b) && right(key, b) == right(&other, b));
        path.push((b, r.hash()));
    }
    r.done();
    let mut new = None;
    for (b, sibling) in path.into_iter().rev() {
        if new.is_none() && b < split {
            new = Some(lift(key, split, add, old));
        }
        old = lift(&other, b, old, sibling);
        if let Some(v) = new {
            new = Some(lift(key, b, v, sibling));
        }
    }
    assert_eq!(old, root);
    new.unwrap_or_else(|| lift(key, split, add, old))
}
