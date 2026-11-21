#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/cells.rs"]
mod cells;
#[allow(dead_code)]
#[path = "../monotone_graph/proof.rs"]
mod proof;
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

fn cut(input: &mut Input<'_>) -> Cut {
    let Some(Body::Cut(c)) = Body::parse(input.take(153)) else {
        panic!("missing source cut")
    };
    c
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"GIsrc001");
    let mode = r.byte();
    let (bits, scope, _, initial, raw_image) = r.profile();
    match mode {
        0 => assert_eq!(initial, h(b"MGstateless1", &[&raw_image])),
        1 => assert_eq!(initial, raw_image),
        _ => panic!("unknown original raw ABI"),
    }
    let rules = Rules::new(scope, initial, bits);
    let graph_image = r.hash();
    let source_image = r.hash();
    let mut index = r.u64();
    let mut root = r.hash();
    let mut current = cut(&mut r);
    let mut peaks: Vec<_> = (0..index.count_ones()).map(|_| r.hash()).collect();
    if index == 0 {
        assert_eq!(root, proof::genesis_root(&rules));
        assert_eq!(current, rules.genesis());
    }
    let mut journal = b"GIclaim1".to_vec();
    journal.extend([mode, bits]);
    for d in [&scope, &graph_image, &source_image] {
        journal.extend(d);
    }
    journal.extend(index.to_be_bytes());
    journal.extend(root);
    journal.extend(current.wire());
    journal.extend(fold(&peaks));
    let n = r.u32();
    assert!(n > 0 && index.checked_add(u64::from(n)).unwrap() < rules.stride);
    for _ in 0..n {
        let next = r.hash();
        let mut patch = b"MGclaim1".to_vec();
        patch.extend([0, bits]);
        for d in [&scope, &root, &next] {
            patch.extend(d);
        }
        env::verify(graph_image, &patch[..]).unwrap();
        let Body::Cut(last) = proof::read_one(&rules, next, rules.addr(2, index + 1), r.field())
        else {
            panic!("missing aligned source cut")
        };
        assert!(current.size < last.size && current.events <= last.events);
        let mut source = b"MGsrc001".to_vec();
        source.extend([mode, bits]);
        source.extend(scope);
        source.extend(index.to_be_bytes());
        source.extend((index + 1).to_be_bytes());
        source.extend(
            Cut {
                rows: 0,
                ..current.clone()
            }
            .wire(),
        );
        source.extend(
            Cut {
                rows: 0,
                ..last.clone()
            }
            .wire(),
        );
        env::verify(source_image, &source[..]).unwrap();

        let mut node = h(
            &[0],
            &[
                b"GIissue1",
                &scope,
                &(index + 1).to_be_bytes(),
                &next,
                &last.wire(),
            ],
        );
        for _ in 0..index.trailing_ones() {
            node = h(&[1], &[&peaks.pop().unwrap(), &node]);
        }
        peaks.push(node);
        index += 1;
        root = next;
        current = last;
    }
    r.done();
    journal.extend(index.to_be_bytes());
    journal.extend(root);
    journal.extend(current.wire());
    journal.extend(fold(&peaks));
    env::commit_slice(&journal);
}
