use ats::{
    dictionary::{self, Auditor, Dictionary, LatestProof},
    log,
};

#[test]
fn every_small_history_and_historical_snapshot_matches_reverse_scan() {
    let keys: [&[u8]; 3] = [b"", &[0, 255], b"absent"];
    let mut checks = 0;
    let mut suffix_checks = 0;
    for mask in 0..32 {
        let mut d = Dictionary::new();
        for i in 0..5 {
            d.append(keys[mask >> i & 1], &[i as u8 / 2]).unwrap();
        }
        let mut retained = Vec::new();
        for size in 0..=5 {
            let snapshot = d.prefix(size).unwrap();
            let cp = snapshot.checkpoint();
            let mut auditor = Auditor::new();
            auditor
                .advance(cp, &d.prove_audit(0, size).unwrap())
                .unwrap();
            for key in keys {
                let proof = snapshot.latest(key);
                let expected = d.records()[..size as usize]
                    .iter()
                    .rev()
                    .find(|r| r.key == key);
                assert_eq!(proof.latest.as_ref().map(|w| &w.record), expected);
                assert_eq!(
                    proof.latest.as_ref().map(|w| &w.record),
                    snapshot.lookup(key).records.last()
                );
                auditor.verify_latest(key, &proof).unwrap();
                for start in 0..=size {
                    let absent = d.records()[start as usize..size as usize]
                        .iter()
                        .all(|r| r.key != key);
                    assert_eq!(snapshot.prove_suffix_absence(key, start).is_ok(), absent);
                    assert_eq!(
                        auditor.verify_suffix_absence(key, start, &proof).is_ok(),
                        absent
                    );
                    suffix_checks += 1;
                }
                assert!(snapshot.prove_suffix_absence(key, size + 1).is_err());
                assert!(
                    auditor
                        .verify_suffix_absence(key, size + 1, &proof)
                        .is_err()
                );
                let encoded = serde_json::to_vec(&proof).unwrap();
                let decoded: LatestProof = serde_json::from_slice(&encoded).unwrap();
                retained.push((cp, key, decoded));
                checks += 1;
            }
        }
        drop(d);
        for (cp, key, proof) in retained {
            dictionary::verify_latest(&cp, key, &proof).unwrap();
        }
    }
    assert_eq!(checks, 576);
    assert_eq!(suffix_checks, 2016);
}

#[test]
fn old_inclusion_remains_valid_but_does_not_establish_latest() {
    let mut d = Dictionary::new();
    d.append(b"alice", b"same-value").unwrap();
    let old = d.checkpoint();
    let old_latest = d.latest(b"alice");
    d.append(b"bob", b"b").unwrap();
    d.append(b"alice", b"same-value").unwrap();
    let cp = d.checkpoint();
    log::verify_inclusion(
        &cp.log,
        0,
        &d.records()[0].encode(),
        &d.log().prove_inclusion(0, 3).unwrap(),
    )
    .unwrap();
    log::verify_consistency(&old.log, &cp.log, &d.log().prove_consistency(1, 3).unwrap()).unwrap();
    let mut stale = d.latest(b"alice");
    stale.latest = old_latest.latest;
    assert!(dictionary::verify_latest(&cp, b"alice", &stale).is_err());
    let mut auditor = Auditor::new();
    auditor.advance(cp, &d.prove_audit(0, 3).unwrap()).unwrap();
    auditor
        .verify_latest(b"alice", &d.latest(b"alice"))
        .unwrap();
    auditor
        .verify_latest(b"missing", &d.latest(b"missing"))
        .unwrap();
}

#[test]
fn malformed_latest_links_absence_and_checkpoint_bounds_are_rejected() {
    let mut d = Dictionary::new();
    d.append(b"alice", b"a0").unwrap();
    let one_cp = d.checkpoint();
    let mut first = d.latest(b"alice");
    first.latest.as_mut().unwrap().previous_chain[0] ^= 1;
    assert!(dictionary::verify_latest(&one_cp, b"alice", &first).is_err());
    d.append(b"alice", b"a1").unwrap();
    d.append(b"bob", b"b0").unwrap();
    let cp = d.checkpoint();
    let proof = d.latest(b"alice");
    for which in 0..6 {
        let mut bad = proof.clone();
        let w = bad.latest.as_mut().unwrap();
        match which {
            0 => w.previous_chain[0] ^= 1,
            1 => w.record.value.push(1),
            2 => w.record.key.push(1),
            3 => w.record.index = cp.log.size,
            4 => bad.latest = None,
            _ => bad.map.head.as_mut().unwrap().count += 1,
        }
        assert!(dictionary::verify_latest(&cp, b"alice", &bad).is_err());
    }
    let mut false_absence = proof.clone();
    false_absence.map.head = None;
    false_absence.latest = None;
    assert!(dictionary::verify_latest(&cp, b"alice", &false_absence).is_err());
    let mut absent = d.latest(b"missing");
    absent.latest = proof.latest.clone();
    assert!(dictionary::verify_latest(&cp, b"missing", &absent).is_err());
    assert!(dictionary::verify_latest(&cp, b"bob", &proof).is_err());
    assert!(dictionary::verify_latest(&one_cp, b"alice", &proof).is_err());
    let mut bad_cp = cp;
    bad_cp.log.size = 1;
    assert!(dictionary::verify_latest(&bad_cp, b"alice", &proof).is_err());
    let mut path = proof;
    path.map.siblings.push(path.map.siblings[0].clone());
    assert!(dictionary::verify_latest(&cp, b"alice", &path).is_err());
}

#[test]
fn a_latest_link_does_not_replace_the_map_log_audit() {
    let mut d = Dictionary::new();
    d.append(b"alice", b"a0").unwrap();
    let old = d.checkpoint();
    let old_proof = d.latest(b"alice");
    d.append(b"alice", b"a1").unwrap();
    let current = d.checkpoint();
    // A map-relative predicate accepts the old head under an explicitly mixed checkpoint.
    let mixed = dictionary::Checkpoint {
        log: current.log,
        map_root: old.map_root,
    };
    dictionary::verify_latest(&mixed, b"alice", &old_proof).unwrap();
    let mut auditor = Auditor::new();
    assert!(
        auditor
            .advance(mixed, &d.prove_audit(0, 2).unwrap())
            .is_err()
    );
    assert_eq!(auditor.checkpoint(), dictionary::Checkpoint::genesis());
    auditor
        .advance(current, &d.prove_audit(0, 2).unwrap())
        .unwrap();
    assert!(auditor.verify_latest(b"alice", &old_proof).is_err());
}
