use ats::{
    dictionary::{self, Checkpoint, Dictionary},
    log,
};
use std::collections::BTreeMap;

fn sample() -> Dictionary {
    let mut d = Dictionary::new();
    for i in 0u64..40 {
        d.append(&(i % 7).to_be_bytes(), &i.to_be_bytes()).unwrap();
    }
    d
}

#[test]
fn complete_histories_match_reference_and_survive_serialization() {
    let d = sample();
    let mut reference = BTreeMap::<Vec<u8>, Vec<_>>::new();
    for r in d.records() {
        reference.entry(r.key.clone()).or_default().push(r.clone());
    }
    let cp = d.checkpoint();
    for (key, records) in reference {
        let proof = d.lookup(&key);
        assert_eq!(proof.records, records);
        let encoded = serde_json::to_vec(&proof).unwrap();
        let decoded = serde_json::from_slice(&encoded).unwrap();
        dictionary::verify_lookup(&cp, &key, &decoded).unwrap();
    }
    dictionary::verify_lookup(&cp, b"absent", &d.lookup(b"absent")).unwrap();
}

#[test]
fn all_audit_intervals_bind_both_endpoints_without_server_state() {
    let mut d = Dictionary::new();
    let mut cps = vec![d.checkpoint()];
    for i in 0u8..10 {
        d.append(&[i % 3], &[i]).unwrap();
        cps.push(d.checkpoint());
    }
    let proofs: Vec<_> = (0..=10)
        .flat_map(|old| (old..=10).map(move |new| (old, new)))
        .map(|(old, new)| (old, new, d.prove_audit(old, new).unwrap()))
        .collect();
    drop(d);
    for (old, new, proof) in proofs {
        dictionary::verify_audit(&cps[old as usize], &cps[new as usize], &proof).unwrap();
    }
}

#[test]
fn omissions_reordering_and_cross_key_responses_fail() {
    let d = sample();
    let cp = d.checkpoint();
    let key = 1u64.to_be_bytes();
    let proof = d.lookup(&key);
    let mut omission = proof.clone();
    omission.records.remove(0);
    assert!(dictionary::verify_lookup(&cp, &key, &omission).is_err());
    let mut wrong = proof.clone();
    wrong.records[0].value.push(0);
    assert!(dictionary::verify_lookup(&cp, &key, &wrong).is_err());
    let mut duplicate = proof.clone();
    duplicate.records[1] = duplicate.records[0].clone();
    assert!(dictionary::verify_lookup(&cp, &key, &duplicate).is_err());
    let mut reordered = proof.clone();
    reordered.records.swap(0, 1);
    assert!(dictionary::verify_lookup(&cp, &key, &reordered).is_err());
    assert!(dictionary::verify_lookup(&cp, b"another key", &proof).is_err());
    let mut false_absence = proof.clone();
    false_absence.map.head = None;
    false_absence.records.clear();
    assert!(dictionary::verify_lookup(&cp, &key, &false_absence).is_err());
    let mut foreign = cp;
    foreign.map_root[0] ^= 1;
    assert!(dictionary::verify_lookup(&foreign, &key, &proof).is_err());
}

#[test]
fn malformed_map_paths_fail() {
    let d = sample();
    let cp = d.checkpoint();
    let key = 0u64.to_be_bytes();
    let p = d.lookup(&key);
    for i in 0..p.map.siblings.len() {
        let mut q = p.clone();
        q.map.siblings[i].hash[0] ^= 1;
        assert!(dictionary::verify_lookup(&cp, &key, &q).is_err());
    }
    let mut q = p.clone();
    q.map.siblings[0].depth = 256;
    assert!(dictionary::verify_lookup(&cp, &key, &q).is_err());
    let mut q = p.clone();
    q.map.siblings.push(q.map.siblings[0].clone());
    assert!(dictionary::verify_lookup(&cp, &key, &q).is_err());
    let mut q = p;
    q.map.siblings.reverse();
    assert!(dictionary::verify_lookup(&cp, &key, &q).is_err());
}

#[test]
fn map_log_link_and_audit_steps_cannot_be_skipped() {
    let d = sample();
    let old = d.prefix(35).unwrap().checkpoint();
    let new = d.checkpoint();
    let p = d.prove_audit(35, 40).unwrap();
    dictionary::verify_audit(&old, &new, &p).unwrap();
    let mut q = p.clone();
    q.steps.remove(0);
    assert!(dictionary::verify_audit(&old, &new, &q).is_err());
    let mut q = p.clone();
    q.steps[0].record.value.push(0);
    assert!(dictionary::verify_audit(&old, &new, &q).is_err());
    let mut q = p.clone();
    q.steps[0].record.index += 1;
    assert!(dictionary::verify_audit(&old, &new, &q).is_err());
    let mut q = p.clone();
    q.steps[0].before.head = None;
    assert!(dictionary::verify_audit(&old, &new, &q).is_err());
    let mut mismatch = new;
    mismatch.map_root = old.map_root;
    assert!(dictionary::verify_audit(&old, &mismatch, &p).is_err());
    let mut mismatch = new;
    mismatch.log.root = old.log.root;
    assert!(dictionary::verify_audit(&old, &mismatch, &p).is_err());
    assert!(dictionary::verify_audit(&new, &old, &p).is_err());
    log::verify_consistency(
        &old.log,
        &new.log,
        &d.log().prove_consistency(35, 40).unwrap(),
    )
    .unwrap();
}

#[test]
fn historical_checkpoints_are_stable_and_binary_data_roundtrips() {
    let mut d = Dictionary::new();
    d.append(b"", &[0, 255]).unwrap();
    let old = d.checkpoint();
    let proof = d.lookup(b"");
    for _ in 0..3 {
        d.append(b"", b"same").unwrap();
    }
    d.append(&[0, 255], b"\0").unwrap();
    assert_eq!(d.prefix(1).unwrap().checkpoint(), old);
    dictionary::verify_lookup(&old, b"", &proof).unwrap();
    assert!(dictionary::verify_lookup(&d.checkpoint(), b"", &proof).is_err());
    assert_eq!(d.lookup(b"").records.len(), 4);
    dictionary::verify_audit(
        &Checkpoint::genesis(),
        &d.checkpoint(),
        &d.prove_audit(0, 5).unwrap(),
    )
    .unwrap();
}

#[test]
fn invalid_empty_state_and_ranges_fail() {
    let d = Dictionary::new();
    let cp = d.checkpoint();
    assert_eq!(cp, Checkpoint::genesis());
    dictionary::verify_lookup(&cp, b"any", &d.lookup(b"any")).unwrap();
    dictionary::verify_audit(&cp, &cp, &d.prove_audit(0, 0).unwrap()).unwrap();
    let mut fake = cp;
    fake.map_root[0] ^= 1;
    assert!(dictionary::verify_audit(&fake, &fake, &Default::default()).is_err());
    assert!(d.prefix(1).is_err());
    assert!(d.prove_audit(1, 0).is_err());
    assert!(d.prove_audit(0, 1).is_err());
}

#[test]
fn auditor_retains_state_after_rejected_transition() {
    let d = sample();
    let mut auditor = dictionary::Auditor::new();
    let cp = d.prefix(35).unwrap().checkpoint();
    auditor.advance(cp, &d.prove_audit(0, 35).unwrap()).unwrap();
    let mut broken = d.prove_audit(35, 40).unwrap();
    broken.steps.pop();
    assert!(auditor.advance(d.checkpoint(), &broken).is_err());
    assert_eq!(auditor.checkpoint(), cp);
    auditor
        .advance(d.checkpoint(), &d.prove_audit(35, 40).unwrap())
        .unwrap();
    auditor
        .verify_lookup(b"absent", &d.lookup(b"absent"))
        .unwrap();
}
