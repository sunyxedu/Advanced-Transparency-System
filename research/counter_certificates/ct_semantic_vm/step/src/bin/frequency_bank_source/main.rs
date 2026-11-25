#![no_main]

use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[allow(dead_code)]
mod births {
    include!("../ordered_catalog_cut_source/catalog.rs");
    include!("births.rs");
}
mod banks;

use wire::{h, hash, Hash, Input};

fn raw_frame(r: &mut Input, peaks: &mut Vec<(u32, Hash)>, base: u64, count: u64) -> Vec<Hash> {
    let mut tiles = Vec::new();
    for width in native::widths(base, count) {
        let mut node = r.hash();
        let mut level = width.ilog2();
        tiles.push(node);
        while peaks.last().is_some_and(|p| p.0 == level) {
            node = h(&[1], &[&peaks.pop().unwrap().1, &node]);
            level += 1;
        }
        assert!(peaks.last().is_none_or(|p| p.0 > level));
        peaks.push((level, node));
    }
    tiles
}

struct Atoms {
    original: native::History,
    directory: Hash,
    used: bool,
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"FQinput1");
    let image = r.hash();
    let journal = r.field();
    env::verify(Digest::from(image), journal).unwrap();
    let mut source = Input(journal);
    assert_eq!(source.take(8), b"CPCARRY1");
    let policy = source.hash();
    let end = source.u64();
    let epochs = source.u32();
    let target = source.hash();
    source.done();
    assert!(epochs > 0);

    let mut names = Vec::new();
    let mut native_keys = Vec::new();
    let mut ids = Vec::new();
    let mut routes_seen = BTreeSet::new();
    let mut ids_seen = BTreeSet::new();
    for _ in 0..r.u32() {
        let name = r.field();
        assert!((1..=1024).contains(&name.len()) && name.iter().all(|v| (33..=126).contains(v)));
        assert!(names.last().is_none_or(|previous| *previous < name));
        let route = h(b"BRROUT01", &[name]);
        let id = h(b"IncName1", &[name]);
        assert!(routes_seen.insert(route) && ids_seen.insert(id));
        names.push(name);
        native_keys.push(route);
        ids.push(id);
    }
    let mut birth = births::Births::new(names);
    let mut banks = banks::Banks::new(ids);
    let mut out = b"FQsrc001".to_vec();
    out.extend_from_slice(&image);
    out.extend_from_slice(&policy);
    out.extend_from_slice(&hash(journal));
    out.extend_from_slice(&epochs.to_be_bytes());
    let mut base = 0u64;
    let mut peaks = Vec::new();
    let mut chain = hash(b"CPCHAIN0");
    for _ in 0..epochs {
        let count = u64::from(r.u32());
        let stop = base.checked_add(count).unwrap();
        assert!(0 < count && count <= 1 << 20 && stop <= end);
        let tiles = raw_frame(&mut r, &mut peaks, base, count);
        let mut mapped = Vec::new();
        let mut previous = None;
        let active = r.u32();
        assert!(u64::from(active) <= count);
        for _ in 0..active {
            let delta = r.u32();
            assert!(u64::from(delta) < count && previous.is_none_or(|p| p < delta));
            previous = Some(delta);
            let pos = base + u64::from(delta);
            let raw = r.hash();
            mapped.push(Atoms {
                original: native::History::atom(pos, raw),
                directory: h(b"IncAtom1", &[&pos.to_be_bytes(), &raw]),
                used: false,
            });
        }
        let mut groups = Vec::new();
        let mut fresh = Vec::new();
        let mut prev_key = None;
        let changed = r.u32();
        assert!(changed as usize <= native_keys.len());
        for _ in 0..changed {
            let k = r.u32();
            assert!(prev_key.is_none_or(|prior| prior < k));
            prev_key = Some(k);
            let route = native_keys[k as usize];
            let len = r.u32() as usize;
            assert!(len > 0 && len <= mapped.len());
            let mut group = native::Group::default();
            let mut posting = Vec::with_capacity(len);
            let mut previous_idx = None;
            for _ in 0..len {
                let idx = r.u32();
                assert!(previous_idx.is_none_or(|i| i < idx));
                previous_idx = Some(idx);
                let atom = &mut mapped[idx as usize];
                atom.used = true;
                group.push(atom.original);
                posting.push(atom.directory);
            }
            let original = group.root();
            if banks.group(k as usize, original.last, &posting) {
                fresh.push(k);
            }
            groups.push((route, original));
        }
        assert!(mapped.iter().all(|atom| atom.used));
        let statement = native::statement(policy, base, count, &tiles, &groups);
        chain = h(b"CPCHAIN1", &[&chain, &statement]);
        let raw = peaks
            .iter()
            .rev()
            .map(|p| p.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap();
        let born = birth.update(&fresh);
        let packed = banks.finish();
        out.extend_from_slice(&stop.to_be_bytes());
        out.extend_from_slice(&raw);
        out.extend_from_slice(&chain);
        for word in [
            banks.through,
            banks.occurrences,
            banks.incidence,
            banks.keys,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&born);
        out.extend_from_slice(&packed);
        base = stop;
    }
    r.done();
    assert_eq!(banks.keys, native_keys.len() as u64);
    assert_eq!((base, chain), (end, target));
    env::commit_slice(&out);
}
