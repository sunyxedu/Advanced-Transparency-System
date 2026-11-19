use super::core::History;
use crate::{index::{hash, Hash}, read};
use std::io::Read;

pub(super) fn read_full(input: &mut impl Read) -> History {
    let h = History {
        first: u64::from_be_bytes(read(input)), last: u64::from_be_bytes(read(input)),
        count: u64::from_be_bytes(read(input)), root: read(input),
    };
    h.check();
    h
}

pub(super) fn read_compact(input: &mut impl Read) -> History {
    match read::<1>(input)[0] {
        0 => {
            let p = u64::from_be_bytes(read(input));
            let h = History { first: p, last: p, count: 1, root: read(input) };
            h.check();
            h
        }
        1 => {
            let h = read_full(input);
            assert!(h.count > 1);
            h
        }
        _ => panic!("invalid compact history type"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Item {
    pub inputs: u64,
    pub height: u32,
    pub history: History,
    pub root: Hash,
}

impl Item {
    fn check(self) {
        assert!(self.inputs > 0);
        assert!(self.height <= 4*(self.inputs.ilog2()+1));
        self.history.check();
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        self.check();
        out.extend_from_slice(&self.inputs.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        self.history.full(out);
        out.extend_from_slice(&self.root);
    }

    pub fn read(input: &mut impl Read) -> Self {
        let item = Self {
            inputs: u64::from_be_bytes(read(input)), height: u32::from_be_bytes(read(input)),
            history: read_full(input), root: read(input),
        };
        item.check();
        item
    }

    pub(super) fn one(h: History) -> Self {
        let mut data = b"NPEND001".to_vec();
        h.full(&mut data);
        Self { inputs: 1, height: 0, history: h, root: hash(&data) }
    }

    pub(super) fn join(left: Self, right: Self) -> Self {
        let mut data = Vec::with_capacity(208);
        data.extend_from_slice(b"NPEND002");
        left.encode(&mut data);
        right.encode(&mut data);
        let item = Self {
            inputs:left.inputs.checked_add(right.inputs).unwrap(), height:left.height.max(right.height)+1,
            history: History::join(left.history,right.history), root: hash(&data),
        };
        item.check();
        item
    }
}

fn close(input: &mut impl Read, parts: &[Item]) -> Option<Item> {
    let mut stack = Vec::new();
    let mut cursor = 0;
    for _ in 0..(2*parts.len()).saturating_sub(1) {
        match read::<1>(input)[0] {
            0 => {
                stack.push(parts[cursor]);
                cursor += 1;
            }
            1 => {
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                stack.push(Item::join(left, right));
            }
            _ => panic!("invalid terminal merge"),
        }
    }
    assert_eq!(cursor, parts.len());
    assert_eq!(stack.len(), usize::from(!parts.is_empty()));
    stack.pop()
}

pub(super) fn append(input: &mut impl Read, old: Option<Item>, h: History) -> Item {
    let n = usize::from(read::<1>(input)[0]);
    assert!(n < 32);
    let mut parts: Vec<Item> = (0..n).map(|_| Item::read(input)).collect();
    assert_eq!(close(input,&parts), old);
    parts.push(Item::one(h));
    let new = close(input,&parts).unwrap();
    assert_eq!(new.inputs, old.map_or(0, |item| item.inputs).checked_add(1).unwrap());
    new
}

pub(super) fn compact_item(input: &mut impl Read) -> Item {
    let inputs = u64::from_be_bytes(read(input));
    if inputs == 1 { return Item::one(read_compact(input)); }
    let short=read::<1>(input)[0];
    let height=if short==255 {
        let h=u32::from(u16::from_be_bytes(read(input)));
        assert!(h>=255);
        h
    } else {u32::from(short)};
    let item = Item {inputs,height,history:read_compact(input),root:read(input)};
    item.check();
    item
}

/// One direct authenticated old item suffices when the prior common cut has length one.
pub(super) fn compact_update(input: &mut impl Read, supplied: Option<Option<Item>>, h: History) -> (Option<Item>,Item) {
    if supplied == Some(None) { return (None,Item::one(h)); }
    let n = usize::from(read::<1>(input)[0]);
    assert!(n < 32);
    if n == 0 {
        assert!(supplied.is_none());
        return (None,Item::one(h));
    }
    if n == 1 {
        let old = supplied.flatten().unwrap_or_else(||compact_item(input));
        return (Some(old),Item::join(old,Item::one(h)));
    }
    let mut parts: Vec<_> = (0..n).map(|_|compact_item(input)).collect();
    let old = close(input,&parts).unwrap();
    if let Some(expected) = supplied { assert_eq!(expected,Some(old)); }
    parts.push(Item::one(h));
    let next = close(input,&parts).unwrap();
    assert_eq!(next.inputs,old.inputs.checked_add(1).unwrap());
    (Some(old),next)
}
