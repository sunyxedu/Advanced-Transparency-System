#![no_main]

use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::BTreeSet;
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod catalog;

use catalog::{Hashes, Head, Pin};
use wire::{h, hash, Hash, Input};

struct Mapped {
    raw: Hash,
    atom: native::History,
    next: usize,
    stop: usize,
}

fn raw_frame(r: &mut Input, raw: &mut Vec<(u32,Hash)>, base: u64, count: u64) -> Vec<Hash> {
    let mut tiles = Vec::new();
    for width in native::widths(base,count) {
        let mut value = r.hash();
        tiles.push(value);
        let mut level = width.ilog2();
        while raw.last().is_some_and(|(l,_)| *l == level) {
            value = h(&[1], &[&raw.pop().unwrap().1,&value]);
            level += 1;
        }
        assert!(raw.last().is_none_or(|(l,_)| *l > level));
        raw.push((level,value));
    }
    tiles
}

fn group_frame(r: &mut Input, hashes: &mut Hashes, routes: &[Hash], used: &mut [bool],
               base: u64, count: u64) -> (Vec<Option<Head>>, Vec<(Hash,native::History)>) {
    let mut mapped = Vec::new();
    let mut total = 0usize;
    let mut prior = None;
    let size = r.u32();
    assert!(u64::from(size) <= count);
    for _ in 0..size {
        let delta = r.u32();
        assert!(u64::from(delta) < count && prior.is_none_or(|p| p < delta));
        prior = Some(delta);
        let next = total;
        let degree = r.u32() as usize;
        assert!(degree > 0 && degree <= routes.len());
        total = next.checked_add(degree).unwrap();
        let raw = r.hash();
        let atom = native::History::atom(base + u64::from(delta),raw);
        mapped.push(Mapped { raw, atom, next, stop: total });
    }
    let mut fresh = vec![None; total];
    let mut groups = Vec::new();
    let mut prior_key = None;
    let keys = r.u32() as usize;
    assert!(keys <= routes.len());
    for _ in 0..keys {
        let key = r.u32();
        assert!(prior_key.is_none_or(|k| k < key));
        prior_key = Some(key);
        used[key as usize] = true;
        let mut group = native::Group::default();
        let mut prior_p = None;
        let occurrences = r.u32() as usize;
        assert!(occurrences > 0 && occurrences <= mapped.len());
        for _ in 0..occurrences {
            let i = r.u32() as usize;
            assert!(prior_p.is_none_or(|prev| prev < i));
            prior_p = Some(i);
            let m = &mut mapped[i];
            assert!(m.next < m.stop);
            let head = hashes.leaf((key,m.atom.first),m.raw);
            fresh[m.next] = Some(head);
            m.next += 1;
            group.push(m.atom);
        }
        groups.push((routes[key as usize],group.root()));
    }
    assert!(mapped.iter().all(|m| m.next == m.stop));
    (fresh,groups)
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"OCcut001");
    let image = r.hash();
    let journal = r.field();
    env::verify(Digest::from(image),journal).unwrap();
    let mut source = Input(journal);
    assert_eq!(source.take(8),b"CPCARRY1");
    let policy = source.hash();
    let terminal = source.u64();
    let epochs = source.u32();
    let target = source.hash();
    source.done();
    assert!(epochs > 0);
    let mut names = Vec::new();
    let mut routes = Vec::new();
    let mut distinct = BTreeSet::new();
    for _ in 0..r.u32() {
        let name = r.field();
        assert!(!name.is_empty() && name.len() <= 1024 && name.iter().all(|c| (33..=126).contains(c)));
        assert!(names.last().is_none_or(|prev| *prev < name));
        names.push(name);
        let key = h(b"BRROUT01", &[name]);
        assert!(distinct.insert(key));
        routes.push(key);
    }
    let mut used = vec![false;names.len()];
    let mut hashes = Hashes::new(names);
    let mut out = b"OCcat001".to_vec();
    out.extend_from_slice(&image);
    out.extend_from_slice(&policy);
    out.extend_from_slice(&hash(journal));
    out.extend_from_slice(&epochs.to_be_bytes());
    let mut chain = hash(b"CPCHAIN0");
    let mut raw = Vec::new();
    let mut issued = Vec::<Pin>::new();
    let mut base = 0u64;
    let mut occurrences = 0u64;
    for _ in 0..epochs {
        let count = u64::from(r.u32());
        assert!(count > 0 && count <= 1 << 20);
        let stop = base.checked_add(count).unwrap();
        assert!(stop <= terminal);
        let tiles = raw_frame(&mut r,&mut raw,base,count);
        let (fresh, groups) = group_frame(&mut r,&mut hashes,&routes,&mut used,base,count);
        let statement = native::statement(policy,base,count,&tiles,&groups);
        chain = h(b"CPCHAIN1", &[&chain,&statement]);
        occurrences = occurrences.checked_add(fresh.len() as u64).unwrap();
        hashes.update(&mut r,&mut issued,occurrences,fresh);
        let raw_root = raw.iter().rev().map(|(_,x)| *x).reduce(|b,a| h(&[1], &[&a,&b])).unwrap();
        out.extend_from_slice(&stop.to_be_bytes());
        out.extend_from_slice(&raw_root);
        out.extend_from_slice(&chain);
        out.extend_from_slice(&occurrences.to_be_bytes());
        out.extend_from_slice(&(issued.len() as u32).to_be_bytes());
        for (size,digest) in &issued {
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(digest);
        }
        base = stop;
    }
    r.done();
    assert!(used.into_iter().all(|v| v));
    assert_eq!((base,chain),(terminal,target));
    env::commit_slice(&out);
}
