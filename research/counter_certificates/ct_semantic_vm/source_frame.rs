//! Normalize a raw-only source frame after applying the configured mapper to each original record.
use crate::index::{self, hash, Frontier, Hash};
use std::io::Read;

#[path = "checkpoint_hash.rs"]
mod core;

pub const SLAB: usize = 4*1024*1024;

pub fn word(r: &mut impl Read) -> u32 {
    let mut bytes = [0; 4];
    r.read_exact(&mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}

pub fn count_and_catalogue(input: &mut impl Read) -> (u32, bool) {
    let field = word(input);
    let count = field & !(1 << 31);
    assert!((1..=1 << 20).contains(&count));
    (count, field >> 31 == 1)
}

pub fn frame(input: &mut impl Read, policy: Hash, base: u64, count: u32, tree_catalogue: bool,
             mut mapped: impl FnMut(&[u8], u64, Hash, &mut Vec<index::Occurrence>)) -> Vec<u8> {
    assert!((1..=1 << 20).contains(&count));
    let mut roots = Vec::new();
    let mut at = base;
    let mut events = Vec::new();
    for size in core::widths(base, u64::from(count)) {
        let mut part = Frontier::default();
        for _ in 0..size {
            let len = word(input) as usize;
            assert!(len <= SLAB-12);
            let mut bytes = vec![0; len+1];
            input.read_exact(&mut bytes[1..]).unwrap();
            let leaf = hash(&bytes);
            part.append(leaf);
            mapped(&bytes[1..], at, leaf, &mut events);
            at += 1;
        }
        roots.push(part.root());
    }
    assert_eq!(input.read(&mut [0]).unwrap(), 0);
    let order = index::ordered(&events);
    let mut cursor = 0;
    let mut groups: Vec<(Hash, core::History)> = Vec::new();
    while cursor < order.len() {
        let name = &events[order[cursor]].key;
        let mut route = b"BRROUT01".to_vec();
        route.extend_from_slice(name);
        let mut group = core::Group::default();
        let mut previous = None;
        while cursor < order.len() && events[order[cursor]].key == *name {
            let e = &events[order[cursor]];
            if Some(e.position) != previous {
                group.push(core::History::atom(e.position, e.raw_leaf));
                previous = Some(e.position);
            }
            cursor += 1;
        }
        groups.push((hash(&route), group.root()));
    }
    core::catalog_statement(policy, base, u64::from(count), &roots, &groups, tree_catalogue)
}
