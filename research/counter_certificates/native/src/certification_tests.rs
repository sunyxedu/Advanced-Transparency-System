use super::*;
use crate::{BucketSeed, Interval, MappingError, ProjectionArchive, verify_projection_history};

#[derive(Clone, Copy)]
struct Mapper { omit_a: bool }

impl ProjectionMapper for Mapper {
    fn id(&self) -> Hash { Sha256::digest(b"certificate-fixture-mapper/v1").into() }
    fn labels(&self, raw: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
        if raw.len() < 2 || raw[0] != 1 { return Err(MappingError::MalformedRecord); }
        Ok([b"domain-a", b"domain-b", b"domain-c"].iter().enumerate()
            .filter(|(index, _)| raw[1] & (1 << index) != 0 && !(*index == 0 && self.omit_a))
            .map(|(_, label)| label.to_vec()).collect())
    }
}

fn context() -> ProjectionContext {
    ProjectionContext { source_id: [42; 32], source_format: [81; 32],
        mapper_id: Mapper { omit_a: false }.id(), base_height: 1 }
}

fn input(position: usize) -> Vec<u8> { vec![1, (position % 8) as u8, position as u8] }
fn seed(interval: Interval) -> BucketSeed {
    let mut bytes = [0u8; 80];
    for part in 0..5 {
        let digest = Sha256::digest(format!("certificate/{}/{}/{part}", interval.start, interval.height).as_bytes());
        bytes[part * 16..(part + 1) * 16].copy_from_slice(&digest[..16]);
    }
    BucketSeed::decode(bytes)
}
fn advance(server: &mut ProjectionArchive<Mapper>, sessions: &mut [ReplaySigningSession<Mapper>], raw: &[u8]) {
    server.append(raw, seed).unwrap();
    let count = server.len();
    let transcript = server.transcript(count).unwrap();
    let checkpoint = server.checkpoint(count).unwrap();
    for session in sessions {
        assert_eq!(session.advance(raw, &transcript, checkpoint).unwrap(), checkpoint);
        let work = session.last_advance_work().unwrap();
        assert!(work.event_steps as u128 <= work.event_steps_bound);
        assert_eq!(work.retained_record_bytes, 0);
        assert_eq!(work.events, transcript.len());
    }
}

// Public, deterministic test keys only. No application keys are generated here.
fn key(index: u8) -> ReplaySigningKey { ReplaySigningKey::from_seed(&[index; 32].into()) }
fn public(key: &ReplaySigningKey) -> ReplayPublicKey {
    ReplayPublicKey::from_verifying_key(&key.verifying_key())
}
fn policy(keys: &[ReplaySigningKey]) -> ReplayPolicy {
    ReplayPolicy::new(context(), public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 3).unwrap()
}
fn source_signature(key: &ReplaySigningKey, checkpoint: &ProjectionCheckpoint) -> Vec<u8> {
    sign_native_source(key, &checkpoint.context,
        &SourceCheckpoint { count: checkpoint.source_count, root: checkpoint.source_root }).unwrap()
}
fn certificate(policy: &ReplayPolicy, source: &ReplaySigningKey,
    sessions: &[ReplaySigningSession<Mapper>], checkpoint: ProjectionCheckpoint) -> ReplayCertificate {
    let source_signature = source_signature(source, &checkpoint);
    let mut attestations: Vec<_> = sessions.iter().map(|session|
        session.attest(policy, &checkpoint, &source_signature).unwrap()).collect();
    attestations.sort_unstable_by_key(|attestation| attestation.signer);
    attestations.truncate(policy.quorum());
    ReplayCertificate { policy_id: policy.id(), checkpoint, source_signature, attestations }
}

#[test]
fn replay_quorum_formula_matches_exhaustive_intersections_and_native_limits() {
    for total in 0u32..=7 {
        for quorum in 0..=total as usize + 1 {
            let sets: Vec<u32> = (0u32..1 << total).filter(|set| set.count_ones() as usize == quorum).collect();
            let smallest_intersection = sets.iter().flat_map(|left| sets.iter().map(move |right|
                (left & right).count_ones() as usize)).min();
            for faults in 0..=total as usize {
                let all_quorums_share_honesty = smallest_intersection.is_some_and(|minimum| minimum > faults);
                let available_without_faults = quorum <= total as usize - faults;
                assert_eq!(valid_quorum(total as usize, faults, quorum),
                    all_quorums_share_honesty && available_without_faults);
            }
        }
    }
    assert!(valid_quorum(usize::MAX, 0, usize::MAX / 2 + 1));
    assert!(valid_quorum(usize::MAX, 0, usize::MAX));
    assert!(!valid_quorum(usize::MAX, usize::MAX, usize::MAX));
    // Two-of-four has one honest signer per certificate when f=1, but the
    // intersection can consist solely of the one Byzantine signer (bit zero).
    assert_eq!((0b0011u32 & 0b0101).count_ones(), 1);
    assert!(!valid_quorum(4, 1, 2));
    assert!(valid_quorum(4, 1, 3));
}

#[test]
fn replay_policy_binds_roles_unique_keys_context_and_fault_parameters() {
    let keys: Vec<_> = (0..5).map(key).collect();
    let original = policy(&keys);
    let mut auditors: Vec<_> = keys[1..].iter().map(public).collect();
    auditors.reverse();
    let reordered = ReplayPolicy::new(context(), public(&keys[0]), auditors.clone(), 1, 3).unwrap();
    assert_eq!(original.id(), reordered.id());
    assert_eq!(original.fault_bound(), 1);
    assert_eq!(original.auditors().len(), 4);
    assert!(original.heap_bytes() >= 4 * std::mem::size_of::<ReplayPublicKey>());
    assert_eq!(public(&keys[0]).as_bytes().len(), 1312);
    auditors[0] = auditors[1].clone();
    assert_eq!(ReplayPolicy::new(context(), public(&keys[0]), auditors, 1, 3).err(), Some(CertificationError::DuplicateKey));
    let mut auditors: Vec<_> = keys[1..].iter().map(public).collect();
    auditors[0] = public(&keys[0]);
    assert_eq!(ReplayPolicy::new(context(), public(&keys[0]), auditors, 1, 3).err(), Some(CertificationError::DuplicateKey));
    assert_eq!(ReplayPolicy::new(context(), public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 2).err(),
        Some(CertificationError::InvalidPolicy));
    let changed = ReplayPolicy::new(context(), public(&keys[0]), keys[1..].iter().map(public).collect(), 0, 3).unwrap();
    assert_ne!(original.id(), changed.id());
    let mut wrong = context();
    wrong.base_height = u32::MAX;
    assert_eq!(ReplayPolicy::new(wrong, public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 3).err(),
        Some(CertificationError::InvalidContext));
    assert_eq!(ReplaySigningSession::new(&original, keys[0].clone(), Mapper { omit_a: false }).err(),
        Some(CertificationError::UnknownSigner));
}

#[test]
fn certified_histories_and_extensions_keep_original_checkpoints_after_later_appends() {
    let keys: Vec<_> = (0..5).map(key).collect();
    let policy = policy(&keys);
    let mut server = ProjectionArchive::new(context(), Mapper { omit_a: false }).unwrap();
    let mut sessions: Vec<_> = keys[1..4].iter().map(|key|
        ReplaySigningSession::new(&policy, key.clone(), Mapper { omit_a: false }).unwrap()).collect();
    let mut certificates = Vec::new();
    for count in 0..=17 {
        if count != 0 {
            advance(&mut server, &mut sessions, &input(count - 1));
        }
        if [0, 1, 7, 17].contains(&count) {
            certificates.push(certificate(&policy, &keys[0], &sessions, server.checkpoint(count).unwrap()));
        }
    }
    let before = server.memory().heap_bytes();
    let authenticated: Vec<_> = certificates.iter().map(|certificate| {
        let (trusted, work) = policy.authenticate(certificate).unwrap();
        assert_eq!(work.source_signature_checks, 1);
        assert_eq!(work.replay_signature_checks, 3);
        assert_eq!(work.signature_bytes, 4 * 2420);
        assert!(work.key_search_comparisons <= 3 * 4);
        assert_eq!(trusted.policy_id(), policy.id());
        for label in [b"domain-a".as_slice(), b"domain-b", b"domain-c", b"absent"] {
            let (proof, _) = server.prove_history(trusted.checkpoint().source_count, label).unwrap();
            assert!(trusted.verify_history(label, &proof).is_some());
            let (latest, _) = server.prove_latest(trusted.checkpoint().source_count, label).unwrap();
            assert!(trusted.verify_latest(label, &latest).is_some());
            assert!(trusted.verify_suffix_absence(label, trusted.checkpoint().source_count, &latest));
        }
        if trusted.checkpoint().source_count > 0 {
            let proof = server.prove_source(trusted.checkpoint().source_count, 0).unwrap();
            assert!(trusted.verify_source(0, &input(0), &proof.hashes));
            assert!(!trusted.verify_source(0, &input(1), &proof.hashes));
        }
        trusted
    }).collect();
    for (new_index, new) in authenticated.iter().enumerate() {
        for old in &authenticated[..=new_index] {
            let proof = server.prove_extension(old.checkpoint().source_count, new.checkpoint().source_count).unwrap();
            assert!(old.verify_extension(new, &proof));
        }
    }
    assert_eq!(server.memory().heap_bytes(), before);
    // Signing a retained old boundary is disallowed by a session already ahead.
    assert_eq!(sessions[0].attest(&policy, &certificates[1].checkpoint, &certificates[1].source_signature),
        Err(CertificationError::ReplayMismatch));
}

#[test]
fn certificates_reject_context_splicing_duplicate_votes_changed_roots_and_bad_signatures() {
    let keys: Vec<_> = (0..5).map(key).collect();
    let policy = policy(&keys);
    let mut server = ProjectionArchive::new(context(), Mapper { omit_a: false }).unwrap();
    let mut sessions: Vec<_> = keys[1..4].iter().map(|key|
        ReplaySigningSession::new(&policy, key.clone(), Mapper { omit_a: false }).unwrap()).collect();
    for position in 0..8 {
        advance(&mut server, &mut sessions, &input(position));
    }
    let original = certificate(&policy, &keys[0], &sessions, server.checkpoint(8).unwrap());
    let reject = |bad: &ReplayCertificate| assert!(policy.authenticate(bad).is_err());
    let mut bad = original.clone();
    bad.policy_id[0] ^= 1; reject(&bad);
    for field in 0..8 {
        let mut bad = original.clone();
        match field {
            0 => bad.checkpoint.context.source_id[0] ^= 1,
            1 => bad.checkpoint.context.source_format[0] ^= 1,
            2 => bad.checkpoint.context.mapper_id[0] ^= 1,
            3 => bad.checkpoint.context.base_height += 1,
            4 => bad.checkpoint.source_count -= 1,
            5 => bad.checkpoint.source_root[0] ^= 1,
            6 => bad.checkpoint.index.count += 1,
            _ => bad.checkpoint.index.root[0] ^= 1,
        }
        reject(&bad);
    }
    for slot in 0..4 {
        for alteration in 0..3 {
            let mut bad = original.clone();
            let bytes = if slot == 0 { &mut bad.source_signature } else { &mut bad.attestations[slot - 1].signature };
            match alteration { 0 => bytes[0] ^= 1, 1 => { bytes.pop(); }, _ => bytes.push(0) }
            reject(&bad);
        }
    }
    bad = original.clone(); bad.attestations.pop(); reject(&bad);
    bad = original.clone(); bad.attestations.push(bad.attestations[0].clone()); reject(&bad);
    bad = original.clone(); bad.attestations[1] = bad.attestations[0].clone(); reject(&bad);
    bad = original.clone(); bad.attestations.swap(0, 1); reject(&bad);
    bad = original.clone(); bad.attestations[0].signer = [255; 32];
    bad.attestations.sort_unstable_by_key(|vote| vote.signer); reject(&bad);
    let changed = ReplayPolicy::new(context(), public(&keys[0]), keys[1..].iter().map(public).collect(), 0, 3).unwrap();
    bad = original.clone(); bad.policy_id = changed.id();
    assert_eq!(changed.authenticate(&bad).err(), Some(CertificationError::InvalidReplaySignature));
    assert_eq!(sessions[0].attest(&changed, &original.checkpoint, &original.source_signature), Err(CertificationError::WrongPolicy));
    assert_eq!(sessions[0].attest(&policy, &original.checkpoint, &[]), Err(CertificationError::InvalidSourceSignature));
    // Even the same key's native source signature cannot become a replay vote.
    let source_vote = source_signature(&keys[1], &original.checkpoint);
    assert!(!verify(&public(&keys[1]), &replay_message(&policy.id(), &original.checkpoint), &source_vote));
    // Reusing the source-tree implementation does not reuse another index
    // protocol's signing domain, even with the same key and source root.
    let ctx = context();
    let legacy_context = ats_grouped_catalog_research::ProjectionContext { source_id: ctx.source_id,
        source_format: ctx.source_format, mapper_id: ctx.mapper_id, base_height: ctx.base_height };
    let legacy = ats_grouped_catalog_research::sign_native_source(&keys[0], &legacy_context,
        &original.checkpoint.source()).unwrap();
    bad = original.clone(); bad.source_signature = legacy; reject(&bad);
}

#[test]
fn honest_replay_signers_refuse_an_authentic_source_with_an_incomplete_mapped_index() {
    let keys: Vec<_> = (0..5).map(key).collect();
    let policy = policy(&keys);
    let mut false_index = ProjectionArchive::new(context(), Mapper { omit_a: true }).unwrap();
    let raw = input(1); // Exactly one domain-a incidence in the pinned semantics.
    false_index.append(&raw, seed).unwrap();
    let checkpoint = false_index.checkpoint(1).unwrap();
    let (omission, _) = false_index.prove_history(1, b"domain-a").unwrap();
    assert!(omission.records.is_empty());
    assert!(verify_projection_history(context(), checkpoint, b"domain-a", &omission).is_some());
    let signature = source_signature(&keys[0], &checkpoint);
    policy.check_source(&checkpoint, &signature).unwrap();

    // A signer consuming the malicious publisher's actual transcript rejects
    // the missing mapped event and cannot attest after that failed advancement.
    let mut rejected = ReplaySigningSession::new(&policy, keys[1].clone(), Mapper { omit_a: false }).unwrap();
    assert!(rejected.advance(&raw, &false_index.transcript(1).unwrap(), checkpoint).is_err());
    assert!(rejected.last_advance_work().is_none());
    assert!(rejected.attest(&policy, &checkpoint, &signature).is_err());

    let mut correct = ProjectionArchive::new(context(), Mapper { omit_a: false }).unwrap();
    let mut honest: Vec<_> = keys[1..4].iter().map(|key|
        ReplaySigningSession::new(&policy, key.clone(), Mapper { omit_a: false }).unwrap()).collect();
    advance(&mut correct, &mut honest, &raw);
    let valid = correct.checkpoint(1).unwrap();
    assert_eq!(valid.source_root, checkpoint.source_root);
    assert_ne!(valid.index, checkpoint.index);
    for session in &honest {
        assert_eq!(session.attest(&policy, &checkpoint, &signature), Err(CertificationError::ReplayMismatch));
    }
    let certificate = certificate(&policy, &keys[0], &honest, valid);
    let (trusted, _) = policy.authenticate(&certificate).unwrap();
    assert!(trusted.verify_history(b"domain-a", &omission).is_none());

    // One corrupted operator can sign arbitrary tuples; repeating its vote is
    // not a quorum, even though the separate source signature is authentic.
    let vote = ReplayAttestation { signer: public(&keys[4]).id(),
        signature: sign(&keys[4], &replay_message(&policy.id(), &checkpoint)).unwrap() };
    let forged = ReplayCertificate { policy_id: policy.id(), checkpoint, source_signature: signature,
        attestations: vec![vote.clone(), vote.clone(), vote] };
    assert_eq!(policy.authenticate(&forged).err(), Some(CertificationError::InvalidQuorum));
}
