use crate::{
    edit::Node,
    native,
    transition::{Cut, Peaks},
    wire::{h, hash, Hash, Input},
};
use std::collections::BTreeSet;
#[derive(Clone, Copy)]
pub(crate) struct Term {
    pub(crate) size: u32,
    pub(crate) first: u32,
    pub(crate) last: u32,
    pub(crate) born: u64,
    pub(crate) value: Hash,
    pub(crate) height: u32,
    pub(crate) left: u32,
    pub(crate) right: u32,
    pub(crate) window: u32,
}
impl Term {
    pub(crate) fn leaf(i: u32, born: u64, value: Hash) -> Self {
        Self {
            size: 1,
            first: i,
            last: i,
            born,
            value,
            height: 0,
            left: 0,
            right: 0,
            window: 0,
        }
    }
    pub(crate) fn join(a: Self, b: Self) -> Self {
        assert!(a.last < b.first);
        Self {
            size: a.size.checked_add(b.size).unwrap(),
            first: a.first,
            last: b.last,
            born: a.born.max(b.born),
            value: h(
                b"ASbranch",
                &[
                    &u64::from(a.size).to_be_bytes(),
                    &a.value,
                    &u64::from(b.size).to_be_bytes(),
                    &b.value,
                ],
            ),
            height: 1 + a.height.max(b.height),
            left: (1 + a.left).max(b.left),
            right: a.right.max(1 + b.right),
            window: (1 + a.window.max(b.window)).max(a.right + b.left),
        }
    }
}
pub(crate) fn at(terms: &[Term], id: u32, n: u32, birth: u64) -> (Node, u32, u32) {
    if n == 0 {
        assert_eq!(id, u32::MAX);
        return (Node(0, hash(b"")), 0, 0);
    }
    let node = terms[id as usize];
    assert!(node.born <= birth && node.size == n);
    (Node(u64::from(n), node.value), node.height, node.window)
}
pub(crate) fn frame(
    r: &mut Input,
    cut: &mut Cut,
    raw: &mut Peaks,
    policy: Hash,
    rows: &[(Hash, u64, Hash)],
    seen: &mut [bool],
) -> u32 {
    let n = r.u32();
    let number = r.u32();
    assert!((1..=1 << 20).contains(&n));
    let start = cut.size;
    let end = start.checked_add(u64::from(n)).unwrap();
    let mut tiles = Vec::new();
    for w in native::widths(start, u64::from(n)) {
        let v = r.hash();
        raw.add(w.ilog2(), v);
        tiles.push(v);
    }
    let mut groups = Vec::new();
    let mut keys = BTreeSet::new();
    let mut amount = 0u32;
    for _ in 0..number {
        let key = r.hash();
        assert!(keys.insert(key));
        let count = r.u32();
        assert!(0 < count && u64::from(count) <= u64::from(n));
        let mut group = native::Group::default();
        for _ in 0..count {
            let id = r.u32() as usize;
            let (k, pos, leaf) = rows[id];
            assert!(k == key && start <= pos && pos < end && !seen[id]);
            seen[id] = true;
            group.push(native::History::atom(pos, leaf));
        }
        groups.push((key, group.root()));
        amount = amount.checked_add(count).unwrap();
    }
    let data = native::statement(policy, start, u64::from(n), &tiles, &groups);
    cut.size = end;
    cut.epoch = cut.epoch.checked_add(1).unwrap();
    cut.raw = raw.root();
    cut.chain = h(b"CPCHAIN1", &[&cut.chain, &data]);
    amount
}
