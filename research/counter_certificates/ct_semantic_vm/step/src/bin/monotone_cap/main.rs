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
use wire::{h, Input};
pub mod index {
    pub use super::wire::{hash, Hash};
}

risc0_zkvm::guest::entry!(main);

fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut input = Input(&data);
    assert_eq!(input.take(8), b"MGcapin1");
    let mode = input.byte();
    let (bits, scope, _, initial, image) = input.profile();
    match mode {
        0 => assert_eq!(initial, h(b"MGstateless1", &[&image])),
        1 => assert_eq!(initial, image),
        _ => panic!("unknown source ABI"),
    };
    let rules = Rules::new(scope, initial, bits);
    // The public verifier pins both receipt families in addition to this cap's own image.
    let graph_image = input.hash();
    let source_image = input.hash();
    let mut root = proof::genesis_root(&rules);
    let patches = input.u32();
    assert!(patches > 0);
    for _ in 0..patches {
        let next = input.hash();
        let mut claim = b"MGclaim1".to_vec();
        claim.extend_from_slice(&[0, bits]);
        for d in [&scope, &root, &next] {
            claim.extend_from_slice(d);
        }
        env::verify(graph_image, &claim[..]).unwrap();
        root = next;
    }
    let mut state = Cut {
        rows: 0,
        ..rules.genesis()
    };
    let mut index = 0u64;
    let sources = input.u32();
    assert!(sources > 0);
    for _ in 0..sources {
        let next = input.u64();
        assert!(index < next && next < rules.stride);
        let Some(Body::Cut(stamp)) = Body::parse(input.take(153)) else {
            panic!("noncanonical source end")
        };
        assert!(stamp.rows == 0 && state.size < stamp.size && state.events <= stamp.events);
        let mut claim = b"MGsrc001".to_vec();
        claim.extend_from_slice(&[mode, bits]);
        claim.extend_from_slice(&scope);
        claim.extend(index.to_be_bytes());
        claim.extend(next.to_be_bytes());
        claim.extend(state.wire());
        claim.extend(stamp.wire());
        env::verify(source_image, &claim[..]).unwrap();
        index = next;
        state = stamp;
    }
    let Body::Cut(final_cut) = proof::read_one(&rules, root, rules.addr(2, index), input.field())
    else {
        panic!("missing issued cut")
    };
    assert_eq!(
        final_cut,
        Cut {
            rows: final_cut.rows,
            ..state
        }
    );
    input.done();
    let mut journal = b"MGcap001".to_vec();
    journal.extend_from_slice(&[mode, bits]);
    for d in [&scope, &graph_image, &source_image, &root] {
        journal.extend_from_slice(d);
    }
    journal.extend(index.to_be_bytes());
    journal.extend(final_cut.wire());
    env::commit_slice(&journal);
}
