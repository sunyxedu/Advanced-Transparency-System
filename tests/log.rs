use ats::{
    hash,
    log::{self, ConsistencyProof, Log},
};

fn reference(leaves: &[Vec<u8>]) -> hash::Hash {
    match leaves.len() {
        0 => hash::empty_log(),
        1 => hash::leaf(&leaves[0]),
        n => {
            let k = (1..n).filter(|x| x.is_power_of_two()).max().unwrap();
            hash::branch(&reference(&leaves[..k]), &reference(&leaves[k..]))
        }
    }
}

#[test]
fn all_small_histories_and_prefixes_match_recursive_definition() {
    let data: Vec<_> = (0u64..80).map(|i| i.to_be_bytes().to_vec()).collect();
    let mut log = Log::new();
    let mut checkpoints = vec![log.checkpoint()];
    for (i, bytes) in data.iter().enumerate() {
        log.append(bytes).unwrap();
        let cp = log.checkpoint();
        assert_eq!(cp.root, reference(&data[..=i]));
        assert_eq!(
            log.stored_hashes() as u64,
            2 * cp.size - u64::from(cp.size.count_ones())
        );
        checkpoints.push(cp);
        for (j, value) in data[..=i].iter().enumerate() {
            let proof = log.prove_inclusion(j as u64, cp.size).unwrap();
            log::verify_inclusion(&cp, j as u64, value, &proof).unwrap();
        }
    }
    for old in 0..=80 {
        assert_eq!(log.checkpoint_at(old).unwrap(), checkpoints[old as usize]);
        for new in old..=80 {
            let proof = log.prove_consistency(old, new).unwrap();
            log::verify_consistency(
                &checkpoints[old as usize],
                &checkpoints[new as usize],
                &proof,
            )
            .unwrap();
        }
    }
}

#[test]
fn boundary_shapes_and_detached_verifiers() {
    let mut log = Log::new();
    for i in 0u64..1025 {
        log.append(&i.to_be_bytes()).unwrap();
    }
    let cases = [1, 2, 3, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025];
    let mut detached = Vec::new();
    for size in cases {
        for i in [0, size / 2, size - 1] {
            detached.push((
                log.checkpoint_at(size).unwrap(),
                i,
                log.prove_inclusion(i, size).unwrap(),
            ));
        }
        for old in cases.into_iter().filter(|&o| o <= size) {
            log::verify_consistency(
                &log.checkpoint_at(old).unwrap(),
                &log.checkpoint_at(size).unwrap(),
                &log.prove_consistency(old, size).unwrap(),
            )
            .unwrap();
        }
    }
    drop(log);
    for (cp, i, proof) in detached {
        log::verify_inclusion(&cp, i, &i.to_be_bytes(), &proof).unwrap();
    }
}

#[test]
fn corrupted_or_noncanonical_log_proofs_are_rejected() {
    let mut log = Log::new();
    for i in 0u64..33 {
        log.append(&i.to_be_bytes()).unwrap();
    }
    let cp = log.checkpoint();
    let proof = log.prove_inclusion(7, 33).unwrap();
    assert!(log::verify_inclusion(&cp, 7, b"wrong", &proof).is_err());
    assert!(log::verify_inclusion(&cp, 8, &7u64.to_be_bytes(), &proof).is_err());
    for i in 0..proof.siblings.len() {
        let mut changed = proof.clone();
        changed.siblings[i][0] ^= 1;
        assert!(log::verify_inclusion(&cp, 7, &7u64.to_be_bytes(), &changed).is_err());
    }
    let mut extra = proof.clone();
    extra.siblings.push([0; 32]);
    assert!(log::verify_inclusion(&cp, 7, &7u64.to_be_bytes(), &extra).is_err());
    let mut short = proof;
    short.siblings.pop();
    assert!(log::verify_inclusion(&cp, 7, &7u64.to_be_bytes(), &short).is_err());
    let old = log.checkpoint_at(13).unwrap();
    let mut extension = log.prove_consistency(13, 33).unwrap();
    extension.suffix[0][0] ^= 1;
    assert!(log::verify_consistency(&old, &cp, &extension).is_err());
    let mut bad_old = old;
    bad_old.root[0] ^= 1;
    assert!(
        log::verify_consistency(&bad_old, &cp, &log.prove_consistency(13, 33).unwrap()).is_err()
    );
    assert!(log::verify_consistency(&cp, &old, &ConsistencyProof::default()).is_err());
    assert!(log.prove_inclusion(33, 33).is_err());
    assert!(log.prove_inclusion(0, 0).is_err());
    assert!(log.prove_consistency(34, 34).is_err());
    assert!(log.checkpoint_at(u64::MAX).is_err());
}

#[test]
fn empty_checkpoints_have_one_canonical_root() {
    let log = Log::new();
    let cp = log.checkpoint();
    assert_eq!(
        hash::hex(&cp.root),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    log::verify_consistency(&cp, &cp, &ConsistencyProof::default()).unwrap();
    let mut forged = cp;
    forged.root = [7; 32];
    assert!(log::verify_consistency(&forged, &forged, &ConsistencyProof::default()).is_err());
}
