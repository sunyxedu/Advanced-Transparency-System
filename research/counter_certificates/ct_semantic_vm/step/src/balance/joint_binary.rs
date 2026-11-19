use super::compact::divergence;
use super::merkle::{direction, fork, leaf};
use super::{index, posting_group, read, route, wrapped_digest, Hash, Head, Vector};
use crate::Group;
use std::collections::BTreeMap;
use std::io::Read;

enum Body {
    Hidden,
    Leaf,
    Branch(u8, Box<Cut>, Box<Cut>),
}

pub(super) struct Cut {
    pub(super) hash: Hash,
    sample: Option<Hash>,
    body: Body,
}

pub(super) fn decode(
    input: &mut impl Read,
    parent: Option<u8>,
    known: &mut BTreeMap<Hash, Head>,
) -> Option<Cut> {
    decode_refs(input,parent,known,&[])
}

pub(super) fn decode_refs(
    input: &mut impl Read, parent: Option<u8>, known: &mut BTreeMap<Hash, Head>,
    references: &[(Hash,Option<Head>)],
) -> Option<Cut> {
    decode_values(input,parent,known,references)
}

pub(super) trait BinaryValue: Copy {
    fn read_value(input: &mut impl Read) -> Self;
    fn leaf_hash(self,key:Hash) -> Hash;
}

impl BinaryValue for Head {
    fn read_value(input:&mut impl Read) -> Self {Head::read_body(input)}
    fn leaf_hash(self,key:Hash) -> Hash {leaf(key,self)}
}

pub(super) fn decode_values<H:BinaryValue>(
    input:&mut impl Read, parent:Option<u8>, known:&mut BTreeMap<Hash,H>, references:&[(Hash,Option<H>)],
) -> Option<Cut> {
    match read::<1>(input)[0] {
        0 => {
            assert!(parent.is_none());
            None
        }
        1 => Some(Cut {
            hash: read(input),
            sample: None,
            body: Body::Hidden,
        }),
        tag @ (2 | 4) => {
            let (key,head) = if tag == 2 {
                (read(input),H::read_value(input))
            } else {
                let rank = u32::from_be_bytes(read(input)) as usize;
                let (k,h) = references[rank];
                (k,h.unwrap())
            };
            assert!(known.insert(key, head).is_none());
            Some(Cut {
                hash: head.leaf_hash(key),
                sample: Some(key),
                body: Body::Leaf,
            })
        }
        3 => {
            let bit = read::<1>(input)[0];
            assert!(parent.is_none_or(|prior| prior < bit));
            let left = Box::new(decode_values(input, Some(bit), known,references).unwrap());
            let right = Box::new(decode_values(input, Some(bit), known,references).unwrap());
            assert!(
                left.sample.is_none_or(|key| !direction(&key, bit))
                    && right.sample.is_none_or(|key| direction(&key, bit))
            );
            if let (Some(a), Some(b)) = (left.sample, right.sample) {
                assert_eq!(divergence(a, b, 1, 256), usize::from(bit));
            }
            let sample = left.sample.or(right.sample);
            assert!(sample.is_some());
            Some(Cut {
                hash: fork(bit, left.hash, right.hash),
                sample,
                body: Body::Branch(bit, left, right),
            })
        }
        _ => panic!("invalid binary cutoff"),
    }
}

pub(super) fn merge(old: Option<&Cut>, items: &[(Hash, Hash)], empty: Hash) -> Hash {
    if items.is_empty() {
        return old.map_or(empty, |node| node.hash);
    }
    let mut first = items[0].0;
    let mut last = items.last().unwrap().0;
    if let Some(node) = old {
        let sample = node.sample.expect("changed key inside an opaque subtree");
        first = first.min(sample);
        last = last.max(sample);
    }
    let old_bit = old.and_then(|node| match &node.body {
        Body::Branch(bit, ..) => Some(*bit),
        _ => None,
    });
    if first == last && old_bit.is_none() {
        return items[0].1;
    }
    let separation = if first == last {
        256
    } else {
        divergence(first, last, 1, 256)
    };
    let bit = separation.min(old_bit.map_or(256, usize::from)) as u8;
    let mid = items.partition_point(|(key, _)| !direction(key, bit));
    let (left, right) = match old {
        Some(Cut {
            body: Body::Branch(b, a, c),
            ..
        }) if *b == bit => (Some(a.as_ref()), Some(c.as_ref())),
        Some(node) if direction(&node.sample.unwrap(), bit) => (None, Some(node)),
        other => (other, None),
    };
    fork(
        bit,
        merge(left, &items[..mid], empty),
        merge(right, &items[mid..], empty),
    )
}

pub(super) fn write_batch(
    input: &mut impl Read,
    state: Vector,
    base: u32,
    raw: &[Hash],
    groups: &[Group],
    segmented: bool,
) -> Vector {
    let empty = index::hash(b"BMEMPTY1");
    let root = if state == [0; 128] {
        empty
    } else {
        let digest = state[..32].try_into().unwrap();
        assert!(digest != empty && wrapped_digest(digest) == state);
        digest
    };
    if groups.is_empty() {
        return state;
    }
    let mut known = BTreeMap::new();
    let cut = decode(input, None, &mut known);
    assert_eq!(cut.as_ref().map_or(empty, |node| node.hash), root);
    let mut fresh = Vec::with_capacity(groups.len());
    for group in groups {
        let key = route(&group.key);
        let head = posting_group(
            input,
            known.get(&key).copied(),
            base,
            raw,
            &group.positions,
            segmented,
        );
        fresh.push((key, leaf(key, head)));
    }
    fresh.sort_unstable_by_key(|v| v.0);
    assert!(fresh.windows(2).all(|p| p[0].0 < p[1].0));
    wrapped_digest(merge(cut.as_ref(), &fresh, empty))
}
