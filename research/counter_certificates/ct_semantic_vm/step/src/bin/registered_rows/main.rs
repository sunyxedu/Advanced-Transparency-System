#![no_main]

mod birth;
#[allow(dead_code)]
#[path = "../monotone_graph/cells.rs"]
mod cells;
#[path = "../../../../checkpoint_pause.rs"]
mod claims;
#[allow(dead_code)]
#[path = "../age_rows/forest.rs"]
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

use cells::{Body, Cut, Rules};
use risc0_zkvm::guest::env;
use std::collections::BTreeMap;
use std::io::Read;
use wire::{h, Hash, Input};
pub mod index {
    pub use super::wire::{hash, Hash};
}

struct Entry {
    key: Hash,
    rank: u64,
    pos: u64,
    next: u64,
    leaf: Hash,
    prior: Hash,
}

impl Entry {
    fn read(r: &mut Input<'_>) -> Self {
        let result = Self {
            key: r.hash(),
            rank: r.u64(),
            pos: r.u64(),
            next: r.u64(),
            leaf: r.hash(),
            prior: r.hash(),
        };
        assert!(result.rank > 0);
        result
    }
    fn tag(&self, scope: &Hash) -> Hash {
        h(
            b"BRleaf01",
            &[
                scope,
                &self.key,
                &self.rank.to_be_bytes(),
                &self.pos.to_be_bytes(),
                &self.next.to_be_bytes(),
                &self.leaf,
                &self.prior,
            ],
        )
    }
    fn successor(&mut self, scope: &Hash, number: u64, key: Hash, pos: u64, leaf: Hash) -> Entry {
        assert!(self.next == 0 && self.key == key && self.pos < pos);
        let prior = h(
            b"MGchain1",
            &[
                scope,
                &key,
                &self.rank.to_be_bytes(),
                &self.pos.to_be_bytes(),
                &self.leaf,
                &self.prior,
            ],
        );
        self.next = number.checked_add(1).unwrap();
        Entry {
            key,
            rank: self.rank.checked_add(1).unwrap(),
            pos,
            next: 0,
            leaf,
            prior,
        }
    }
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
    let (grouped, joint, statement) = match r.take(8) {
        b"BRinput1" => (false, false, b"BRclaim1"),
        b"BGinput1" => (true, false, b"BGclaim1"),
        b"BRinput2" => (false, true, b"BRclaim2"),
        b"BGinput2" => (true, true, b"BGclaim2"),
        _ => panic!("unknown registered source"),
    };
    let mode = r.byte();
    let (bits, scope, _, initial, image) = r.profile();
    wire::source_initial(mode, initial, image);
    let rules = Rules::new(scope, initial, bits);
    let mut index = r.u64();
    let mut rows = r.hash();
    let mut births = r.hash();
    let Some(Body::Cut(mut old)) = Body::parse(r.take(153)) else {
        panic!("missing starting cutoff")
    };
    assert_eq!(old.rows, old.events);
    if index == 0 {
        assert_eq!(
            old,
            Cut {
                rows: 0,
                ..rules.genesis()
            }
        );
        assert_eq!(rows, forest::empty_root(&scope));
        assert_eq!(births, wire::hash(b"BMEMPTY1"));
    }
    let mut peaks: Vec<_> = (0..index.count_ones()).map(|_| r.hash()).collect();
    let mut root = h(b"BRheads1", &[&scope, &rows, &births]);
    let mut claim = statement.to_vec();
    claim.extend([mode, bits]);
    claim.extend(scope);
    claim.extend(image);
    claim.extend(index.to_be_bytes());
    claim.extend(root);
    claim.extend(old.wire());
    claim.extend(fold(&peaks));
    let (events, cuts) =
        interval::collected_kind(r.field(), mode, bits, scope, index, &old, &rules, grouped);
    let mut emitted = events.into_iter();
    for mut cut in cuts {
        let n = r.u32() as usize;
        assert!(n as u64 <= cut.events - old.events && n <= r.0.len() / 128);
        let mut external = BTreeMap::new();
        let mut previous = None;
        for _ in 0..n {
            let id = r.u64();
            let item = Entry::read(&mut r);
            assert!(
                id < old.events
                    && item.pos < old.size
                    && item.next == 0
                    && previous.is_none_or(|j| j < id)
            );
            previous = Some(id);
            external.insert(id, item);
        }
        let mut changed = BTreeMap::new();
        let mut registrations = Vec::new();
        let mut fresh: Vec<Entry> = Vec::new();
        for number in old.events..cut.events {
            let (key, pos, leaf) = emitted.next().unwrap();
            assert!(old.size <= pos && pos < cut.size);
            let id = r.u64();
            let new = if id == u64::MAX {
                if joint {
                    registrations.push((key, birth::leaf(&scope, &key, pos)));
                } else {
                    births = birth::insert(&scope, births, &key, pos, r.field());
                }
                Entry {
                    key,
                    rank: 1,
                    pos,
                    next: 0,
                    leaf,
                    prior: h(b"MGkey001", &[&scope, &key]),
                }
            } else {
                assert!(id < number);
                if id < old.events {
                    let mut prev = external.remove(&id).unwrap();
                    let was = prev.tag(&scope);
                    let new = prev.successor(&scope, number, key, pos, leaf);
                    changed.insert(id, (id, was, prev.tag(&scope)));
                    new
                } else {
                    fresh[(id - old.events) as usize].successor(&scope, number, key, pos, leaf)
                }
            };
            fresh.push(new);
        }
        assert!(external.is_empty() && cut.events < rules.stride);
        if joint {
            births = ct_semantic_step::balance::birth_batch::insert(
                births,
                &mut registrations,
                r.field(),
            );
        }
        let updates: Vec<_> = changed.into_values().rev().collect();
        let added: Vec<_> = fresh.into_iter().map(|v| v.tag(&scope)).collect();
        rows = forest::apply(&scope, rows, old.events, &updates, &added, r.field());
        root = h(b"BRheads1", &[&scope, &rows, &births]);
        cut.rows = cut.events;
        let mut leaf = h(
            &[0],
            &[
                b"BRissue1",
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
        index += 1;
        old = cut;
    }
    assert!(emitted.next().is_none());
    r.done();
    claim.extend(index.to_be_bytes());
    claim.extend(root);
    claim.extend(old.wire());
    claim.extend(fold(&peaks));
    env::commit_slice(&claim);
}
