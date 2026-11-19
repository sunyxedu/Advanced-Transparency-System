use super::{index, posting_group, read, route, wrapped_digest, Hash, Head, Vector};
use std::io::Read;

pub(super) fn direction(key: &Hash, bit: u8) -> bool {
    key[usize::from(bit) / 8] & (128 >> (bit % 8)) != 0
}

pub(super) fn leaf(key: Hash, head: Head) -> Hash {
    let mut data = b"BMLEAF01".to_vec();
    data.extend_from_slice(&key);
    data.extend_from_slice(&head.encode()[1..]);
    index::hash(&data)
}

fn lift(key: &Hash, bit: u8, value: Hash, sibling: Hash) -> Hash {
    let (left, right) = if direction(key, bit) {
        (sibling, value)
    } else {
        (value, sibling)
    };
    fork(bit, left, right)
}

pub(super) fn fork(bit: u8, left: Hash, right: Hash) -> Hash {
    let mut data = [0; 73];
    data[..8].copy_from_slice(b"BMFORK01");
    data[8] = bit;
    data[9..41].copy_from_slice(&left);
    data[41..].copy_from_slice(&right);
    index::hash(&data)
}

fn write(
    input: &mut impl Read,
    root: Hash,
    empty: Hash,
    base: u32,
    raw: &[Hash],
    group: &super::super::Group,
    segmented: bool,
) -> Hash {
    let key = route(&group.key);
    match read::<1>(input)[0] {
        0 => {
            assert_eq!(root, empty);
            return leaf(
                key,
                posting_group(input, None, base, raw, &group.positions, segmented),
            );
        }
        1 => {}
        _ => panic!("bad binary leaf tag"),
    }
    let occupant: Hash = read(input);
    let head = Head::read_body(input);
    let count = usize::from(u16::from_be_bytes(read(input)));
    assert!(count <= 256);
    let mut path = Vec::with_capacity(count);
    let mut last = None;
    for _ in 0..count {
        let bit = read::<1>(input)[0];
        assert!(last.is_none_or(|b| b < bit) && direction(&occupant, bit) == direction(&key, bit));
        path.push((bit, read(input)));
        last = Some(bit);
    }
    let same = key == occupant;
    let new_leaf = leaf(
        key,
        posting_group(
            input,
            same.then_some(head),
            base,
            raw,
            &group.positions,
            segmented,
        ),
    );
    let split = if same {
        0
    } else {
        super::compact::divergence(key, occupant, 1, 256) as u8
    };
    let mut old_hash = leaf(occupant, head);
    let mut new_hash = same.then_some(new_leaf);
    for (bit, sibling) in path.into_iter().rev() {
        if new_hash.is_none() && bit < split {
            new_hash = Some(lift(&key, split, new_leaf, old_hash));
        }
        old_hash = lift(&key, bit, old_hash, sibling);
        new_hash = new_hash.map(|h| lift(&key, bit, h, sibling));
    }
    assert_eq!(old_hash, root);
    new_hash.unwrap_or_else(|| lift(&key, split, new_leaf, old_hash))
}

pub(super) fn write_batch(
    input: &mut impl Read,
    encoded: Vector,
    base: u32,
    raw: &[Hash],
    groups: &[super::super::Group],
    segmented: bool,
) -> Vector {
    let empty = index::hash(b"BMEMPTY1");
    let mut root = if encoded == [0; 128] {
        empty
    } else {
        let h = encoded[..32].try_into().unwrap();
        assert!(h != empty && wrapped_digest(h) == encoded);
        h
    };
    for group in groups {
        root = write(input, root, empty, base, raw, group, segmented);
    }
    if root == empty {
        [0; 128]
    } else {
        wrapped_digest(root)
    }
}
