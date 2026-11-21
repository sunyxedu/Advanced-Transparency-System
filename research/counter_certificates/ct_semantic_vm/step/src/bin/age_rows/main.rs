#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/cells.rs"]
mod cells;
#[path = "../../../../checkpoint_pause.rs"]
mod claims;
mod forest;
#[allow(dead_code)]
#[path = "../monotone_graph/source_interval.rs"]
mod interval;
#[path = "../../../../checkpoint_hash.rs"]
mod original;
#[allow(dead_code)]
#[path = "../monotone_graph/source.rs"]
mod source;
#[path = "../monotone_graph/wire.rs"]
mod wire;

use cells::{Body, Cut, Resource, Rules};
use risc0_zkvm::guest::env;
use std::collections::BTreeMap;
use std::io::Read;
use wire::{h, Hash, Input};
pub mod index {
    pub use super::wire::{hash, Hash};
}

fn fold(peaks: &[Hash]) -> Hash {
    let mut it = peaks.iter().rev();
    let Some(right) = it.next() else {
        return wire::hash(b"");
    };
    it.fold(*right, |acc, left| h(&[1], &[left, &acc]))
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"ARinput1");
    let mode = r.byte();
    let (bits, scope, _, initial, image) = r.profile();
    match mode {
        0 => assert_eq!(initial, h(b"MGstateless1", &[&image])),
        1 => assert_eq!(initial, image),
        _ => panic!("unknown ABI"),
    }
    let rules = Rules::new(scope, initial, bits);
    let tag = |v: &[u8]| h(b"MG-leaf1", &[&scope, v]);
    let mut index = r.u64();
    let mut root = r.hash();
    let Some(Body::Cut(mut old)) = Body::parse(r.take(153)) else {
        panic!("missing original cutoff")
    };
    if index == 0 {
        assert_eq!(old, rules.genesis());
        assert_eq!(
            root,
            forest::singleton(&scope, &tag(&rules.genesis_row_wire()))
        );
    }
    let mut peaks: Vec<_> = (0..index.count_ones()).map(|_| r.hash()).collect();
    let mut claim = b"ARclaim1".to_vec();
    claim.extend([mode, bits]);
    claim.extend(scope);
    claim.extend(image);
    claim.extend(index.to_be_bytes());
    claim.extend(root);
    claim.extend(old.wire());
    claim.extend(fold(&peaks));
    let mut events = Vec::new();
    let mut cuts = Vec::new();
    let raw = interval::verify_with(
        r.field(),
        |k, pos, v| events.push((k, pos, v)),
        |cut| cuts.push(cut.clone()),
    );
    let last = index.checked_add(cuts.len() as u64).unwrap();
    assert!(index < last && last < rules.stride);
    let mut expected = b"MGsrc001".to_vec();
    expected.extend([mode, bits]);
    expected.extend(scope);
    expected.extend(index.to_be_bytes());
    expected.extend(last.to_be_bytes());
    expected.extend(
        Cut {
            rows: 0,
            ..old.clone()
        }
        .wire(),
    );
    expected.extend(cuts.last().unwrap().wire());
    assert_eq!(raw, expected);
    let mut emitted = events.into_iter();
    for mut cut in cuts {
        let ext = r.u32() as u64;
        assert!(ext <= cut.events - old.events && ext as usize <= r.0.len() / 4);
        let mut external = BTreeMap::new();
        let mut prior = None;
        for _ in 0..ext {
            let bytes = r.field();
            let Some(Body::Row(row)) = Body::parse(bytes) else {
                panic!("missing external resource")
            };
            let id = row.ordinal();
            assert!(id < old.rows && row.live_at_entry(old.size) && prior.is_none_or(|j| j < id));
            prior = Some(id);
            external.insert(id, (tag(bytes), row));
        }
        let mut fresh: Vec<Resource> = Vec::new();
        let mut updates = BTreeMap::new();
        for event in old.events + 1..=cut.events {
            let (k, pos, leaf) = emitted.next().unwrap();
            let id = r.u64();
            let first = old.rows.checked_add(fresh.len() as u64).unwrap();
            assert!(id < first && old.size <= pos && pos < cut.size);
            let created = if id < old.rows {
                let (before, mut live) = external.remove(&id).unwrap();
                let result = live.retire(&rules, first, event, cut.size, k, pos, leaf);
                updates.insert(id, (id, before, tag(&live.wire())));
                result
            } else {
                fresh[(id - old.rows) as usize].retire(&rules, first, event, cut.size, k, pos, leaf)
            };
            fresh.extend(created);
        }
        assert!(external.is_empty() && cut.events < rules.stride);
        cut.rows = old.rows.checked_add(fresh.len() as u64).unwrap();
        assert!(cut.rows <= rules.stride);
        let added: Vec<_> = fresh.into_iter().map(|v| tag(&v.wire())).collect();
        let changed: Vec<_> = updates.into_values().rev().collect();
        root = forest::apply(&scope, root, old.rows, &changed, &added, r.field());
        let mut leaf = h(
            &[0],
            &[
                b"ARissue1",
                &scope,
                &(index + 1).to_be_bytes(),
                &root,
                &cut.wire(),
            ],
        );
        for _ in 0..index.trailing_ones() {
            leaf = h(&[1], &[&peaks.pop().unwrap(), &leaf]);
        }
        peaks.push(leaf);
        old = cut;
        index += 1;
    }
    assert!(emitted.next().is_none());
    r.done();
    claim.extend(index.to_be_bytes());
    claim.extend(root);
    claim.extend(old.wire());
    claim.extend(fold(&peaks));
    env::commit_slice(&claim);
}
