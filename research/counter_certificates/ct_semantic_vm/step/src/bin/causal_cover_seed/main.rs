//! Initialize a live historical range state from an endorsed exact-band catalog.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[allow(dead_code)]
#[path = "../causal_cover/shape.rs"]
mod shape;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
#[path = "../covering_history/capacities.rs"]
mod capacities;

use edit::Node;
use shape::Shape;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy)]
struct Band {
    first: u64,
    end: u64,
    lower: u32,
    count: u32,
    height: u32,
    window: u32,
    digest: Hash,
}

impl Band {
    fn read(r: &mut Input) -> Self {
        let band = Self {
            first: r.u64(),
            end: r.u64(),
            lower: r.u32(),
            count: r.u32(),
            height: r.u32(),
            window: r.u32(),
            digest: r.hash(),
        };
        assert!(band.first <= band.end && band.lower <= band.count && band.height <= band.window);
        band
    }

    fn leaf(&self) -> Hash {
        h(&[0], &[
            b"CVband01", &self.first.to_be_bytes(), &self.end.to_be_bytes(),
            &self.lower.to_be_bytes(), &self.count.to_be_bytes(), &self.height.to_be_bytes(),
            &self.window.to_be_bytes(), &self.digest,
        ])
    }
}

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"CSinpt01");
    let cv_image = r.hash();
    let base_image = r.hash();
    let parent = r.field();
    env::verify(Digest::from(cv_image), parent).unwrap();
    let mut q = Input(parent);
    assert_eq!(q.take(8), b"CVclaim1");
    assert_eq!(q.byte(), 0);
    assert_eq!(q.hash(), base_image);
    let policy = q.hash();
    let epoch = q.u32();
    let size = q.u64();
    let raw = q.hash();
    let chain = q.hash();
    let count = q.u32();
    let bands = q.u32();
    let cv_root = q.hash();
    let refs = q.byte();
    assert!(epoch > 0 && u64::from(epoch) <= size && (1..=2).contains(&refs));
    let proof_refs = q.take(64 * usize::from(refs));
    q.done();
    let h_star = capacities::CAPACITY.partition_point(|n| *n < count);
    assert!(bands > 0 && bands as usize <= 2 + h_star);

    let mut original = Peaks::default();
    let mut descriptors: Vec<Band> = Vec::new();
    for _ in 0..bands {
        let b = Band::read(&mut r);
        if let Some(previous) = descriptors.last() {
            assert_eq!(b.first, previous.end.checked_add(1).unwrap());
            assert!(b.lower > previous.count);
        } else {
            assert_eq!((b.first, b.lower, b.count), (0, 0, 0));
            assert_eq!(b.digest, hash(b""));
        }
        original.add(0, b.leaf());
        descriptors.push(b);
    }
    assert_eq!(original.root(), cv_root);
    let last = *descriptors.last().unwrap();
    assert_eq!((last.end, last.count), (size, count));

    // CV splits before the first occurrence even when one occurrence still has H*(1) = H*(0).
    let start = if descriptors.len() >= 2 && descriptors[1].count == 1 {
        assert_eq!(descriptors[1].lower, 1);
        descriptors[1].first = 0;
        descriptors[1].lower = 0;
        1
    } else {
        0
    };
    let exact = *descriptors.last().unwrap();
    let exact_shape = Shape::parse(&mut r);
    assert_eq!(exact_shape.count, u64::from(count));
    assert_eq!(exact_shape.height, u64::from(exact.height));
    assert_eq!(exact_shape.window, u64::from(exact.window));
    let (live, shape) = shape::freeze(r.field(), Node(u64::from(count), exact.digest), exact_shape);
    r.done();
    let mut archive = Peaks::default();
    let last_index = descriptors.len() - 1;
    for b in &descriptors[start..last_index] {
        archive.add(0,b.leaf());
    }
    let history = archive.root();
    archive.add(0, Band {
        digest: live.1,
        height: u32::try_from(shape.height).unwrap(),
        window: u32::try_from(shape.window).unwrap(),
        ..exact
    }.leaf());
    let cut = Cut { epoch, size, raw, chain, flat: live };
    let mut claim = b"CAseed01".to_vec();
    claim.extend(cv_image);
    claim.extend(base_image);
    claim.extend(policy);
    claim.extend(cut.wire());
    shape.encode(&mut claim);
    claim.extend(exact.first.to_be_bytes());
    claim.extend(exact.lower.to_be_bytes());
    claim.extend(u32::try_from(last_index-start).unwrap().to_be_bytes());
    claim.extend(history);
    claim.extend(archive.root());
    claim.push(refs);
    claim.extend(proof_refs);
    env::commit_slice(&claim);
}
