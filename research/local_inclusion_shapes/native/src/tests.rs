use super::*;
use ats_compact_radix_experiment::{Belt, CanonicalVerifier, DigestProof, Program};
use std::sync::Arc;

const CONTEXT: [u8;32] = [0x43;32];
fn record(i: u64) -> Vec<u8> {
    if i % 7 == 0 { return vec![]; }
    if i % 5 == 0 { return b"repeated arbitrary record".to_vec(); }
    let mut out = i.to_be_bytes().to_vec();
    out.extend(std::iter::repeat_n((31*i) as u8,(i%83) as usize));
    out
}
fn program(topology: Topology) -> Arc<Program> {
    Arc::new(match topology {
        Topology::Flat => Program::flat(128),
        Topology::Nested { flat_limit } => Program::with_flat_prefix(128,flat_limit as usize),
    })
}

fn complete_history(topology: Topology) {
    let p = program(topology);
    let mut log = Belt::<2>::new(CONTEXT,p.clone());
    let mut saved = Vec::new();
    for n in 1..=129 {
        log.append(&record(n-1)).unwrap();
        for i in 0..n {
            let proof = log.archive().inclusion(n,i).unwrap();
            let (steps,work) = path(n,i,topology).unwrap();
            assert_eq!(steps.len(),proof.steps.len());
            for (expected,actual) in steps.iter().zip(&proof.steps) {
                assert_eq!(actual.siblings.len(),1);
                assert_eq!(expected.end-expected.start,actual.siblings[0].size);
                assert_eq!(expected.left,actual.slot == 1);
            }
            assert!(work.far_selections <= 1 && work.selection_probes <= 6);
            let digests = DigestProof { hashes: proof.steps.iter().map(|s| s.siblings[0].digest).collect() };
            saved.push((log.archive().root(),i,digests));
        }
    }
    drop(log);
    let old = CanonicalVerifier::<2>::new(CONTEXT,p);
    let new = DirectVerifier::new(CONTEXT,topology);
    for (cp,i,proof) in saved {
        old.inclusion(cp,i,&record(i),&proof).unwrap();
        new.inclusion(cp,i,&record(i),&proof).unwrap();
    }
}
#[test]
fn detached_flat_history() { complete_history(Topology::Flat); }
#[test]
fn detached_nested_zero_history() { complete_history(Topology::Nested { flat_limit: 0 }); }
#[test]
fn detached_nested_eight_history() { complete_history(Topology::Nested { flat_limit: 8 }); }

#[test]
fn u64_paths_match_full_python_tree_and_close_arbitrary_opaque_roots() {
    let rows: serde_json::Value = serde_json::from_str(include_str!("../fixtures/paths.json")).unwrap();
    for row in rows.as_array().unwrap() {
        let n = row["n"].as_u64().unwrap();
        let index = row["index"].as_u64().unwrap();
        let topology = if row["mode"] == "flat" { Topology::Flat }
            else { Topology::Nested { flat_limit: row["flat_limit"].as_u64().unwrap() } };
        let oracle: Vec<_> = row["path"].as_array().unwrap().iter().map(|x| Sibling {
            start: x[0].as_u64().unwrap(), end: x[1].as_u64().unwrap(), left: x[2].as_bool().unwrap(),
        }).collect();
        let (actual,work) = path(n,index,topology).unwrap();
        assert_eq!(actual,oracle,"n={n}, i={index}, {topology:?}");
        assert!(work.far_selections <= 1 && work.selection_probes <= 6);
        // Opaque siblings form an arbitrary accepted root, not a claim that
        // an enormous source history has actually been stored or opened.
        let mut proof = DigestProof::default();
        let data = b"synthetic path record";
        let mut cp = Summary::leaf(&CONTEXT,data);
        for (i,node) in oracle.iter().enumerate() {
            let digest = [i as u8;48];
            proof.hashes.push(digest);
            let sibling = Summary { size: node.end-node.start, digest };
            let children = if node.left { [sibling,cp] } else { [cp,sibling] };
            cp = Summary::join(&CONTEXT,&children).unwrap();
        }
        assert_eq!(cp.size,n);
        DirectVerifier::new(CONTEXT,topology).inclusion(cp,index,data,&proof).unwrap();
        CanonicalVerifier::<2>::new(CONTEXT,program(topology)).inclusion(cp,index,data,&proof).unwrap();
    }
}

#[test]
fn reject_changed_transcripts_and_bad_endpoints() {
    let topology = Topology::Nested { flat_limit: 8 };
    let mut log = Belt::<2>::new(CONTEXT,program(topology));
    for i in 0..4096 { log.append(&record(i)).unwrap(); }
    let cp = log.archive().root();
    let proof = log.archive().canonical_inclusion(cp.size,17).unwrap();
    drop(log);
    let verifier = DirectVerifier::new(CONTEXT,topology);
    verifier.inclusion(cp,17,&record(17),&proof).unwrap();
    for i in 0..proof.hashes.len() {
        let mut bad = proof.clone(); bad.hashes[i][0] ^= 1;
        assert!(verifier.inclusion(cp,17,&record(17),&bad).is_err());
    }
    let mut bad = proof.clone(); bad.hashes.push([0;48]);
    assert!(verifier.inclusion(cp,17,&record(17),&bad).is_err());
    let mut bad = proof.clone(); bad.hashes.pop();
    assert!(verifier.inclusion(cp,17,&record(17),&bad).is_err());
    assert!(verifier.inclusion(cp,17,b"wrong",&proof).is_err());
    assert!(verifier.inclusion(cp,18,&record(17),&proof).is_err());
    assert!(DirectVerifier::new([0x44;32],topology).inclusion(cp,17,&record(17),&proof).is_err());
    assert!(DirectVerifier::new(CONTEXT,Topology::Flat).inclusion(cp,17,&record(17),&proof).is_err());
    assert!(path(0,0,topology).is_err());
    assert!(path(1,1,topology).is_err());
    assert!(path(u64::MAX,0,topology).is_err());
    assert!(path(128,0,Topology::Nested { flat_limit: 129 }).is_err());
    let mut oversized = cp; oversized.size = u64::MAX;
    assert!(verifier.inclusion(oversized,17,&record(17),&proof).is_err());
}

#[test]
fn far_boundary_regression_does_not_scan_all_ranges() {
    for n in [7_859_730_850u64, 11_184_809, 187_649_984_473_769] {
        for flat_limit in [0,8] {
            let (_,work) = path(n,n-1,Topology::Nested { flat_limit }).unwrap();
            assert_eq!(work.far_selections,1);
            assert!(work.near_boundary_probes <= 3 && work.selection_probes <= 6);
        }
    }
}
