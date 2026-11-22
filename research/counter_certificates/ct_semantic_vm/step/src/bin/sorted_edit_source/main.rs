//! Prove a sorted occurrence transition and optionally connect its terminal cut to the original issuers.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod transition;
use transition::{issuer, previous, update, Peaks};
use wire::{h, hash, Input};

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"EBinput1");
    let bootstrap = r.hash();
    let step = r.hash();
    let policy = r.hash();
    let mode = r.byte();
    let (mut cut, mut catalogue) = previous(&mut r, bootstrap, step, policy, mode);
    let frames = r.u32();
    if frames > 0 {
        let mut raw = Peaks::resume(&mut r, cut.size, cut.raw);
        let mut releases = Peaks::resume(&mut r, u64::from(cut.epoch), catalogue);
        for _ in 0..frames {
            update(&mut r, &mut cut, &mut raw, policy);
            releases.add(0, h(&[0], &[b"BHcut001", &cut.wire()]));
        }
        catalogue = releases.root();
    }
    let count = r.byte();
    assert!(count <= 2 && (frames > 0 || mode == 2 && count > 0));
    let mut claim = (if count == 0 { b"EBcore01" } else { b"EBbound1" }).to_vec();
    claim.extend(bootstrap);
    claim.extend(step);
    if count != 0 {
        claim.extend(b"BHclaim1");
    }
    claim.extend(policy);
    claim.extend(cut.wire());
    claim.extend(catalogue);
    if count != 0 {
        claim.push(count);
        let mut kinds = BTreeSet::new();
        let mut profile = None;
        for _ in 0..count {
            let image = r.hash();
            let journal = r.field();
            env::verify(Digest::from(image), journal).unwrap();
            let (kind, p) = issuer(journal, cut);
            assert!(kinds.insert(kind) && profile.is_none_or(|v| v == p));
            profile = Some(p);
            claim.extend(image);
            claim.extend(hash(journal));
        }
    }
    r.done();
    env::commit_slice(&claim);
}
