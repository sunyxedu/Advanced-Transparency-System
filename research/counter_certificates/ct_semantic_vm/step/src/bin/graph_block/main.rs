#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/cells.rs"]
mod cells;
#[allow(dead_code)]
#[path = "../monotone_graph/proof.rs"]
mod proof;
mod trace;
#[path = "../monotone_graph/wire.rs"]
mod wire;

use cells::{Body, Cut, Rules};
use risc0_zkvm::guest::env;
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
    assert_eq!(r.take(8), b"GBinput1");
    let mode = r.byte();
    let (bits, scope, _, initial, raw_image) = r.profile();
    match mode {
        0 => assert_eq!(initial, h(b"MGstateless1", &[&raw_image])),
        1 => assert_eq!(initial, raw_image),
        _ => panic!("unknown original source ABI"),
    }
    let rules = Rules::new(scope, initial, bits);
    let source_image = r.hash();
    let a = r.u64();
    let before = r.hash();
    let Some(Body::Cut(old)) = Body::parse(r.take(153)) else {
        panic!("incorrect initial cutoff")
    };
    if a == 0 {
        assert_eq!(before, proof::genesis_root(&rules));
        assert_eq!(old, rules.genesis());
    }
    let mut peaks: Vec<_> = (0..a.count_ones()).map(|_| r.hash()).collect();
    let entering_history = fold(&peaks);
    let b = r.u64();
    let after = r.hash();
    assert!(a < b && b < rules.stride);
    let (timeline, cuts) = trace::derive(&rules, a, &old, b, r.field());
    r.done();
    assert_eq!(timeline.entering, before);
    assert_eq!(timeline.changes.last().unwrap().1, after);
    let last = cuts.last().unwrap();
    let mut raw = b"MGsrc001".to_vec();
    raw.extend([mode, bits]);
    raw.extend(scope);
    raw.extend(a.to_be_bytes());
    raw.extend(b.to_be_bytes());
    raw.extend(
        Cut {
            rows: 0,
            ..old.clone()
        }
        .wire(),
    );
    raw.extend(
        Cut {
            rows: 0,
            ..last.clone()
        }
        .wire(),
    );
    env::verify(source_image, &raw[..]).unwrap();
    let mut index = a;
    for ((clock, root), cut) in timeline.changes.into_iter().zip(&cuts) {
        assert_eq!(clock, cut.size);
        let mut node = h(
            &[0],
            &[
                b"GIissue1",
                &scope,
                &(index + 1).to_be_bytes(),
                &root,
                &cut.wire(),
            ],
        );
        for _ in 0..index.trailing_ones() {
            node = h(&[1], &[&peaks.pop().unwrap(), &node]);
        }
        peaks.push(node);
        index += 1;
    }
    let mut claim = b"GBclaim1".to_vec();
    claim.extend([mode, bits]);
    claim.extend(scope);
    claim.extend(source_image);
    for (i, root, cut, j) in [
        (a, before, &old, entering_history),
        (b, after, last, fold(&peaks)),
    ] {
        claim.extend(i.to_be_bytes());
        claim.extend(root);
        claim.extend(cut.wire());
        claim.extend(j);
    }
    env::commit_slice(&claim);
}
