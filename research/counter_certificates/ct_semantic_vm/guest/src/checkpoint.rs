use super::{ct_mapper_start, hash, index, mapped, word, Frontier, Hash, MAPPER, SLAB};
use risc0_zkvm::guest::env;
use std::io::Read;

mod core { include!("../../checkpoint_hash.rs"); }

fn frame(input: &mut impl Read, base: u64, count: u32) -> Vec<u8> {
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
    core::statement(MAPPER, base, u64::from(count), &roots, &groups)
}

pub fn run() {
    #[cfg(feature = "stream-checkpoint")]
    let mut next = 0u64;
    unsafe { ct_mapper_start() }
    loop {
        let mut input = env::stdin();
        let mut start = [0; 8];
        input.read_exact(&mut start).unwrap();
        let base = u64::from_be_bytes(start);
        let count = word(&mut input);
        #[cfg(feature = "stream-checkpoint")]
        {
            assert_eq!(base, next);
            next = base.checked_add(u64::from(count)).unwrap();
        }
        env::commit_slice(&frame(&mut input, base, count));
        #[cfg(feature = "stream-checkpoint")]
        env::pause(0);
        #[cfg(not(feature = "stream-checkpoint"))]
        break;
    }
}
