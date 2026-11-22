//! Prove, compose and endorse intervals of original sorted occurrence transitions.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[path = "../sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Point(Cut, Hash);
impl Point {
    fn read(r: &mut Input) -> Self {
        let result = Self(Cut::parse(r), r.hash());
        let p = result.0;
        if p.epoch == 0 {
            assert!(p == Cut::genesis() && result.1 == hash(b""));
        } else {
            assert!(u64::from(p.epoch) <= p.size);
            if p.flat.0 == 0 {
                assert_eq!(p.flat.1, hash(b""));
            }
        }
        result
    }
    fn put(&self, data: &mut Vec<u8>) {
        data.extend(self.0.wire());
        data.extend(self.1);
    }
}
fn edge(r: &mut Input, image: Hash, policy: Hash) -> (Point, Point) {
    let journal = r.field();
    env::verify(Digest::from(image), journal).unwrap();
    let mut q = Input(journal);
    assert_eq!(q.take(8), b"ETedge01");
    assert_eq!((q.hash(), q.hash()), (image, policy));
    let endpoints = (Point::read(&mut q), Point::read(&mut q));
    assert!(
        endpoints.0 .0.epoch < endpoints.1 .0.epoch && endpoints.0 .0.size < endpoints.1 .0.size
    );
    q.done();
    endpoints
}
fn seal(r: &mut Input, image: Hash, policy: Hash, first: Point, last: Point) -> Vec<u8> {
    let bootstrap = r.hash();
    let prefix_step = r.hash();
    let mode = r.byte();
    let (prior, history) = transition::previous(r, bootstrap, prefix_step, policy, mode);
    assert!(Point(prior, history) == first);
    let count = r.byte();
    assert!(count <= 2);
    let mut out = if count == 0 {
        b"ETraw001".to_vec()
    } else {
        b"ETbound1".to_vec()
    };
    out.extend(bootstrap);
    out.extend(prefix_step);
    out.extend(image);
    if count == 0 {
        let mapper = r.hash();
        let journal = r.field();
        env::verify(Digest::from(mapper), journal).unwrap();
        let mut q = Input(journal);
        assert_eq!(q.take(8), b"CPCARRY1");
        assert_eq!(q.hash(), policy);
        assert_eq!(q.u64(), last.0.size);
        assert_eq!(q.u32(), last.0.epoch);
        assert_eq!(q.hash(), last.0.chain);
        q.done();
        out.extend(mapper);
    } else {
        out.extend(b"BHclaim1");
    }
    out.extend(policy);
    last.put(&mut out);
    if count != 0 {
        out.push(count);
        let mut kinds = BTreeSet::new();
        let mut profile = None;
        for _ in 0..count {
            let issuer = r.hash();
            let journal = r.field();
            env::verify(Digest::from(issuer), journal).unwrap();
            let (kind, p) = transition::issuer(journal, last.0);
            assert!(kinds.insert(kind) && profile.is_none_or(|old| old == p));
            profile = Some(p);
            out.extend(issuer);
            out.extend(hash(journal));
        }
    }
    out
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    let mode = r.take(8);
    let image = r.hash();
    let policy = r.hash();
    let (start, end) = match mode {
        b"ETopen01" => {
            let first = Point::read(&mut r);
            let mut cut = first.0;
            let n = r.u32();
            assert!(n > 0);
            let mut raw = Peaks::resume(&mut r, cut.size, cut.raw);
            let mut history = Peaks::resume(&mut r, u64::from(cut.epoch), first.1);
            for _ in 0..n {
                transition::update(&mut r, &mut cut, &mut raw, policy);
                history.add(0, h(&[0], &[b"BHcut001", &cut.wire()]));
            }
            (first, Point(cut, history.root()))
        }
        b"ETjoin01" => {
            let left = edge(&mut r, image, policy);
            let right = edge(&mut r, image, policy);
            assert!(left.1 == right.0);
            (left.0, right.1)
        }
        b"ETseal01" => edge(&mut r, image, policy),
        _ => panic!("unknown native edge mode"),
    };
    let result = if mode == b"ETseal01" {
        seal(&mut r, image, policy, start, end)
    } else {
        let mut result = b"ETedge01".to_vec();
        result.extend(image);
        result.extend(policy);
        start.put(&mut result);
        end.put(&mut result);
        result
    };
    r.done();
    env::commit_slice(&result);
}
