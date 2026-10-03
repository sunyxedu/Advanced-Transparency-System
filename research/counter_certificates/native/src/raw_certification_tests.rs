use super::*;
use crate::{RawIndexProfile, RawLogArchive, BucketSeed, Interval, MappingError, ProjectionError,
    ProjectionContext, sign_native_source, REPLAY_SIGNATURE_BYTES};

#[derive(Clone, Copy)]
struct Mapper { wrong: bool }
impl ProjectionMapper for Mapper {
    fn id(&self) -> Hash { [73; 32] }
    fn labels(&self, input: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
        if input.len() != 3 || input[0] != 1 { return Err(MappingError::MalformedRecord); }
        Ok([b"a", b"b", b"c"].iter().enumerate().filter(|(i, _)| input[1] & (1 << i) != 0)
            .map(|(i, label)| if self.wrong && i == 0 { b"wrong".to_vec() } else { label.to_vec() }).collect())
    }
}
fn profiles() -> [RawIndexProfile; 3] {
    [RawIndexProfile::Persistent, RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: 0 },
        RawIndexProfile::Compact { density: 4, max_keys: 4, base_height: 2 }]
}
fn context(profile: RawIndexProfile) -> RawLogContext {
    RawLogContext { source_id: [91; 32], source_format: [27; 32], mapper_id: Mapper { wrong: false }.id(), profile }
}
fn input(position: usize) -> [u8; 3] { [1, (position % 8) as u8, position as u8] }
fn seed(interval: Interval) -> BucketSeed { crate::compact_oracle::seed(interval, false) }
// Public fixture keys, not application keys or a randomness implementation.
fn key(i: u8) -> ReplaySigningKey { ReplaySigningKey::from_seed(&[i; 32].into()) }
fn public(key: &ReplaySigningKey) -> ReplayPublicKey { ReplayPublicKey::from_verifying_key(&key.verifying_key()) }
fn policy(ctx: RawLogContext, keys: &[ReplaySigningKey]) -> RawReplayPolicy {
    RawReplayPolicy::new(ctx, public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 3).unwrap()
}
fn sessions(policy: &RawReplayPolicy, keys: &[ReplaySigningKey]) -> Vec<RawSigningSession<Mapper>> {
    keys[1..4].iter().map(|k| RawSigningSession::new(policy, k.clone(), Mapper { wrong: false }).unwrap()).collect()
}
fn advance(server: &mut RawLogArchive<Mapper>, sessions: &mut [RawSigningSession<Mapper>], raw: &[u8]) {
    let producer = server.append(raw, seed).unwrap(); let cp = server.checkpoint(server.len()).unwrap();
    let transcript = server.transcript(server.len()).unwrap().0;
    for session in sessions {
        assert_eq!(session.advance(raw, &transcript, cp).unwrap(), cp); assert_eq!(session.checkpoint().unwrap(), cp);
        let work = session.last_advance_work().unwrap(); assert_eq!(work.index_hashes, producer.index_hashes);
        assert_eq!(work.source_leaf_hash_bytes, producer.source_leaf_hash_bytes); assert_eq!(work.retained_record_bytes, 0);
        assert!(work.compact_service_steps as u128 <= work.compact_service_bound);
        assert_eq!(session.replay_memory(), RawAuditMemory { index: server.memory().index, source_tree: server.memory().source_tree });
    }
}

#[test]
fn streaming_raw_signers_preserve_certificates_original_queries_and_fail_closed() {
    use crate::{RawWireMessage, encode_raw_message, decode_raw_message};
    let keys: Vec<_> = (41..46).map(key).collect(); let ctx = context(RawIndexProfile::Persistent); let p = policy(ctx, &keys);
    let mut stream: Vec<_> = keys[1..4].iter().map(|k| RawStreamingSigningSession::new(&p, k.clone(), Mapper { wrong: false }).unwrap()).collect();
    let mut full = RawSigningSession::new(&p, keys[1].clone(), Mapper { wrong: false }).unwrap();
    let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap(); let mut certificates = Vec::new();
    assert_eq!(stream[0].signer(), full.signer()); assert!(stream[0].last_advance_work().is_none());
    for count in 0..=17 {
        if count > 0 {
            let raw = input(count - 1); let producer = server.append(&raw, |_| panic!("no seeds")).unwrap();
            let cp = server.checkpoint(count).unwrap(); let transcript = server.transcript(count).unwrap().0;
            assert_eq!(full.advance(&raw, &transcript, cp).unwrap(), cp);
            for session in &mut stream {
                assert_eq!(session.advance(&raw, &transcript, cp).unwrap(), cp); assert_eq!(session.checkpoint().unwrap(), full.checkpoint().unwrap());
                let work = session.last_advance_work().unwrap(); assert_eq!(work.index.hashes(), producer.index_hashes);
                assert_eq!(work.projection.source_leaf_hash_bytes + work.source.leaf_hash_bytes, producer.source_leaf_hash_bytes);
                assert!(session.replay_memory().index.map.leaf_nodes <= 4);
            }
        }
        if [0, 1, 7, 17].contains(&count) {
            let cp = server.checkpoint(count).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap();
            let mut attestations: Vec<_> = stream.iter().map(|s| s.attest(&p, cp, &source_signature).unwrap()).collect();
            attestations.sort_unstable_by_key(|a| a.signer);
            let cert = RawReplayCertificate { policy_id: p.id(), checkpoint: cp, source_signature, attestations };
            let bytes = encode_raw_message(&RawWireMessage::Certificate(cert.clone())).unwrap(); assert_eq!(bytes.len(), 10034);
            let RawWireMessage::Certificate(decoded) = decode_raw_message(&bytes).unwrap() else { panic!() };
            assert_eq!(decoded, cert); let (trusted, work) = p.authenticate(&decoded).unwrap();
            assert_eq!(trusted.checkpoint(), cp); assert_eq!((work.source_signature_checks, work.replay_signature_checks), (1, 3));
            // A full-state signer's vote can replace the same streaming signer's
            // vote under the identical policy/message, without a format change.
            let mut mixed = cert.clone(); let vote = full.attest(&p, cp, &cert.source_signature).unwrap(); let signer = vote.signer;
            *mixed.attestations.iter_mut().find(|a| a.signer == signer).unwrap() = vote;
            assert_eq!(p.authenticate(&mixed).unwrap().0, trusted); certificates.push(cert);
        }
    }
    assert!(stream[0].replay_memory().heap_bytes() < full.replay_memory().heap_bytes());
    let trusted: Vec<_> = certificates.iter().map(|c| p.authenticate(c).unwrap().0).collect(); let mut queries = 0; let mut extensions = 0;
    for cp in &trusted { for label in [b"a".as_slice(), b"b", b"c", b"absent"] {
        let n = cp.checkpoint().source_count; let history = server.prove_history(n, label).unwrap().0;
        let values = cp.verify_history(label, &history).unwrap();
        let expected: Vec<_> = (0..n).filter(|&i| match label { b"a" => i % 8 & 1 != 0, b"b" => i % 8 & 2 != 0, b"c" => i % 8 & 4 != 0, _ => false }).collect();
        assert_eq!(values.iter().map(|r| r.position).collect::<Vec<_>>(), expected);
        let latest = server.prove_latest(n, label).unwrap().0;
        assert_eq!(cp.verify_latest(label, &latest).unwrap().map(|r| r.position), expected.last().copied());
        for start in [0, n / 2, n, n + 1] {
            assert_eq!(cp.verify_suffix_absence(label, start, &latest), start <= n && expected.last().is_none_or(|&last| last < start));
        }
        queries += 1;
    } }
    for (i, old) in trusted.iter().enumerate() { for new in &trusted[i..] {
        let proof = server.prove_extension(old.checkpoint().source_count, new.checkpoint().source_count).unwrap();
        assert!(old.verify_extension(new, &proof)); extensions += 1;
    } }
    assert_eq!((certificates.len(), queries, extensions), (4, 16, 10));
    let old = &certificates[2]; assert_eq!(stream[0].attest(&p, old.checkpoint, &old.source_signature).err(), Some(CertificationError::ReplayMismatch));
    let current = &certificates[3]; let mut bad_source = current.source_signature.clone(); bad_source[0] ^= 1;
    assert_eq!(stream[0].attest(&p, current.checkpoint, &bad_source).err(), Some(CertificationError::InvalidSourceSignature));
    assert_eq!(RawStreamingSigningSession::new(&p, keys[0].clone(), Mapper { wrong: false }).err(), Some(CertificationError::UnknownSigner));
    let mut wrong = ctx; wrong.source_format[0] ^= 1; let other = policy(wrong, &keys);
    assert_eq!(stream[0].attest(&other, current.checkpoint, &current.source_signature).err(), Some(CertificationError::WrongPolicy));
    let compact_policy = policy(context(profiles()[1]), &keys);
    assert!(RawStreamingSigningSession::new(&compact_policy, keys[1].clone(), Mapper { wrong: false }).is_err());
    server.append(&input(17), |_| panic!()).unwrap(); let cp = server.checkpoint(18).unwrap(); let mut transcript = server.transcript(18).unwrap().0;
    transcript[0].checkpoint.root[0] ^= 1;
    assert!(stream[0].advance(&input(17), &transcript, cp).is_err()); assert!(stream[0].last_advance_work().is_none());
    assert_eq!(stream[0].checkpoint().err(), Some(CertificationError::Projection(ProjectionError::Failed)));
    assert_eq!(stream[0].attest(&p, current.checkpoint, &current.source_signature).err(), Some(CertificationError::Projection(ProjectionError::Failed)));
}
#[test]
fn streaming_compact_raw_signers_preserve_certificates_original_queries_and_fail_closed() {
    use crate::{RawWireMessage, encode_raw_message, decode_raw_message};
    let keys: Vec<_> = (41..46).map(key).collect();
    for profile in profiles().into_iter().skip(1) {
        let ctx = context(profile); let p = policy(ctx, &keys);
        let mut stream: Vec<_> = keys[1..4].iter().map(|k| RawStreamingCompactSigningSession::new(&p, k.clone(), Mapper { wrong: false }).unwrap()).collect();
        let mut full = RawSigningSession::new(&p, keys[1].clone(), Mapper { wrong: false }).unwrap();
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap(); let mut certificates = Vec::new();
        assert_eq!(stream[0].signer(), full.signer()); assert!(stream[0].last_advance_work().is_none());
        for count in 0..=17 {
            if count > 0 {
                let raw = input(count - 1); let producer = server.append(&raw, seed).unwrap();
                let cp = server.checkpoint(count).unwrap(); let transcript = server.transcript(count).unwrap().0;
                assert_eq!(full.advance(&raw, &transcript, cp).unwrap(), cp);
                for session in &mut stream {
                    assert_eq!(session.advance(&raw, &transcript, cp).unwrap(), cp); assert_eq!(session.checkpoint().unwrap(), full.checkpoint().unwrap());
                    let work = session.last_advance_work().unwrap();
                    assert!(work.compact_service_steps as u128 <= work.compact_service_bound);
                    assert_eq!(work.compact_service_bound, producer.compact_service_bound);
                    assert_eq!(work.projection.source_leaf_hash_bytes + work.source.leaf_hash_bytes, producer.source_leaf_hash_bytes);
                    assert!(session.replay_memory().index.pending_jobs <= session.replay_memory().index.heights);
                }
            }
            if [0, 1, 7, 17].contains(&count) {
                let cp = server.checkpoint(count).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap();
                let mut attestations: Vec<_> = stream.iter().map(|s| s.attest(&p, cp, &source_signature).unwrap()).collect();
                attestations.sort_unstable_by_key(|a| a.signer);
                let cert = RawReplayCertificate { policy_id: p.id(), checkpoint: cp, source_signature, attestations };
                let bytes = encode_raw_message(&RawWireMessage::Certificate(cert.clone())).unwrap(); assert_eq!(bytes.len(), 10040);
                let RawWireMessage::Certificate(decoded) = decode_raw_message(&bytes).unwrap() else { panic!() };
                assert_eq!(decoded, cert); let (trusted, work) = p.authenticate(&decoded).unwrap();
                assert_eq!(trusted.checkpoint(), cp); assert_eq!((work.source_signature_checks, work.replay_signature_checks), (1, 3));
                // A full-state signer's vote can replace the same streaming signer's
                // vote under the identical policy/message, without a format change.
                let mut mixed = cert.clone(); let vote = full.attest(&p, cp, &cert.source_signature).unwrap(); let signer = vote.signer;
                *mixed.attestations.iter_mut().find(|a| a.signer == signer).unwrap() = vote;
                assert_eq!(p.authenticate(&mixed).unwrap().0, trusted); certificates.push(cert);
            }
        }
        let trusted: Vec<_> = certificates.iter().map(|c| p.authenticate(c).unwrap().0).collect(); let mut queries = 0; let mut extensions = 0;
        for cp in &trusted { for label in [b"a".as_slice(), b"b", b"c", b"absent"] {
            let n = cp.checkpoint().source_count; let history = server.prove_history(n, label).unwrap().0;
            let values = cp.verify_history(label, &history).unwrap();
            let expected: Vec<_> = (0..n).filter(|&i| match label { b"a" => i % 8 & 1 != 0, b"b" => i % 8 & 2 != 0, b"c" => i % 8 & 4 != 0, _ => false }).collect();
            assert_eq!(values.iter().map(|r| r.position).collect::<Vec<_>>(), expected);
            let latest = server.prove_latest(n, label).unwrap().0;
            assert_eq!(cp.verify_latest(label, &latest).unwrap().map(|r| r.position), expected.last().copied());
            for start in [0, n / 2, n, n + 1] {
                assert_eq!(cp.verify_suffix_absence(label, start, &latest), start <= n && expected.last().is_none_or(|&last| last < start));
            }
            queries += 1;
        } }
        for (i, old) in trusted.iter().enumerate() { for new in &trusted[i..] {
            let proof = server.prove_extension(old.checkpoint().source_count, new.checkpoint().source_count).unwrap();
            assert!(old.verify_extension(new, &proof)); extensions += 1;
        } }
        assert_eq!((certificates.len(), queries, extensions), (4, 16, 10));
        let old = &certificates[2]; assert_eq!(stream[0].attest(&p, old.checkpoint, &old.source_signature).err(), Some(CertificationError::ReplayMismatch));
        let current = &certificates[3]; let mut bad_source = current.source_signature.clone(); bad_source[0] ^= 1;
        assert_eq!(stream[0].attest(&p, current.checkpoint, &bad_source).err(), Some(CertificationError::InvalidSourceSignature));
        assert_eq!(RawStreamingCompactSigningSession::new(&p, keys[0].clone(), Mapper { wrong: false }).err(), Some(CertificationError::UnknownSigner));
        let mut wrong = ctx; wrong.source_format[0] ^= 1; let other = policy(wrong, &keys);
        assert_eq!(stream[0].attest(&other, current.checkpoint, &current.source_signature).err(), Some(CertificationError::WrongPolicy));
        let persistent_policy = policy(context(RawIndexProfile::Persistent), &keys);
        assert!(RawStreamingCompactSigningSession::new(&persistent_policy, keys[1].clone(), Mapper { wrong: false }).is_err());
        server.append(&input(17), seed).unwrap(); let cp = server.checkpoint(18).unwrap(); let mut transcript = server.transcript(18).unwrap().0;
        transcript[0].checkpoint.root[0] ^= 1;
        assert!(stream[0].advance(&input(17), &transcript, cp).is_err()); assert!(stream[0].last_advance_work().is_none());
        assert_eq!(stream[0].checkpoint().err(), Some(CertificationError::Projection(ProjectionError::Failed)));
        assert_eq!(stream[0].attest(&p, current.checkpoint, &current.source_signature).err(), Some(CertificationError::Projection(ProjectionError::Failed)));
    }
}

fn certificate(policy: &RawReplayPolicy, source: &ReplaySigningKey, sessions: &[RawSigningSession<Mapper>], cp: RawLogCheckpoint) -> RawReplayCertificate {
    let source_signature = sign_raw_source(source, cp.context, cp.source()).unwrap();
    let mut attestations: Vec<_> = sessions.iter().map(|s| s.attest(policy, cp, &source_signature).unwrap()).collect();
    attestations.sort_unstable_by_key(|v| v.signer);
    RawReplayCertificate { policy_id: policy.id(), checkpoint: cp, source_signature, attestations }
}
fn encoded_context(ctx: RawLogContext) -> Vec<u8> {
    let mut bytes = Vec::new(); bytes.extend(ctx.source_id); bytes.extend(ctx.source_format); bytes.extend(ctx.mapper_id);
    match ctx.profile { RawIndexProfile::Persistent => bytes.push(1),
        RawIndexProfile::Perfect { max_keys, failure_bits } => { bytes.extend([2, max_keys]); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::SetChain { failure_bits } => { bytes.push(3); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::CappedChain { failure_bits } => { bytes.push(4); bytes.extend(failure_bits.to_be_bytes()); }
        RawIndexProfile::Compact { density, max_keys, base_height } => { bytes.extend([0, density, max_keys]); bytes.extend(base_height.to_be_bytes()); } }
    bytes
}

#[test]
fn raw_certificate_policy_and_messages_bind_literal_domains_roles_and_profiles() {
    let keys: Vec<_> = (41..46).map(key).collect(); let mut ids = Vec::new();
    for profile in profiles() {
        let ctx = context(profile); let p = policy(ctx, &keys); ids.push(p.id());
        assert_eq!((p.context(), p.quorum(), p.fault_bound(), p.auditors().len()), (ctx, 3, 1, 4));
        assert!(p.heap_bytes() >= 4 * std::mem::size_of::<ReplayPublicKey>());
        let mut roster: Vec<_> = keys[1..].iter().map(public).collect(); roster.reverse();
        assert_eq!(RawReplayPolicy::new(ctx, public(&keys[0]), roster.clone(), 1, 3).unwrap().id(), p.id());
        roster.sort_by_key(ReplayPublicKey::id);
        let mut bytes = b"ats-raw/replay-policy/ml-dsa-44/v1\0".to_vec(); bytes.extend(encoded_context(ctx)); bytes.extend(public(&keys[0]).as_bytes());
        for n in [4u64, 1, 3] { bytes.extend(n.to_be_bytes()); } for k in &roster { bytes.extend(k.as_bytes()); }
        assert_eq!(p.id(), Hash::from(Sha256::digest(bytes)));
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap(); server.append(&input(1), seed).unwrap(); let cp = server.checkpoint(1).unwrap();
        let mut bytes = b"ats-raw/native-source/ml-dsa-44/v1\0".to_vec(); bytes.extend(ctx.source_id); bytes.extend(ctx.source_format);
        bytes.extend(1u64.to_be_bytes()); bytes.extend(cp.source_root); assert_eq!(source_message(ctx, cp.source()), bytes);
        let mut bytes = b"ats-raw/semantic-replay/ml-dsa-44/v1\0".to_vec(); bytes.extend(p.id()); bytes.extend(encoded_context(ctx));
        bytes.extend(1u64.to_be_bytes()); bytes.extend(cp.source_root); bytes.extend((cp.index.count as u64).to_be_bytes()); bytes.extend(cp.index.root);
        assert_eq!(replay_message(p.id(), cp), bytes);
        let mut duplicate = roster.clone(); duplicate[0] = duplicate[1].clone();
        assert_eq!(RawReplayPolicy::new(ctx, public(&keys[0]), duplicate, 1, 3).err(), Some(CertificationError::DuplicateKey));
        let mut duplicate = roster.clone(); duplicate[0] = public(&keys[0]);
        assert_eq!(RawReplayPolicy::new(ctx, public(&keys[0]), duplicate, 1, 3).err(), Some(CertificationError::DuplicateKey));
        assert_eq!(RawReplayPolicy::new(ctx, public(&keys[0]), roster.clone(), 1, 2).err(), Some(CertificationError::InvalidPolicy));
        assert_ne!(RawReplayPolicy::new(ctx, public(&keys[0]), roster, 0, 3).unwrap().id(), p.id());
        assert_eq!(RawSigningSession::new(&p, keys[0].clone(), Mapper { wrong: false }).err(), Some(CertificationError::UnknownSigner));
        let mut wrong = ctx; wrong.mapper_id[0] ^= 1; let wrong = policy(wrong, &keys);
        assert_eq!(RawSigningSession::new(&wrong, keys[1].clone(), Mapper { wrong: false }).err(), Some(CertificationError::Projection(ProjectionError::MapperMismatch)));
    }
    assert!(ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id)));
    let ctx = context(RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: usize::BITS });
    assert_eq!(RawReplayPolicy::new(ctx, public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 3).err(), Some(CertificationError::InvalidContext));
}

#[test]
fn raw_certified_original_queries_extensions_and_replica_costs_match_for_both_backends() {
    let keys: Vec<_> = (41..46).map(key).collect(); let mut certificates_checked = 0; let mut history_checked = 0; let mut extensions = 0;
    let mut source_messages = Vec::new();
    for profile in profiles() {
        let ctx = context(profile); let p = policy(ctx, &keys); let mut sessions = sessions(&p, &keys);
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap(); let mut certificates = Vec::new();
        for count in 0..=17 {
            if count > 0 { advance(&mut server, &mut sessions, &input(count - 1)); }
            if [0, 1, 7, 17].contains(&count) { certificates.push(certificate(&p, &keys[0], &sessions, server.checkpoint(count).unwrap())); }
        }
        source_messages.push(source_message(ctx, server.checkpoint(17).unwrap().source()));
        let retained = server.memory(); let trusted: Vec<_> = certificates.iter().map(|c| {
            let (trusted, work) = p.authenticate(c).unwrap(); assert_eq!(trusted.checkpoint(), c.checkpoint); assert_eq!(trusted.policy_id(), p.id());
            assert_eq!((work.source_signature_checks, work.replay_signature_checks, work.signature_bytes), (1, 3, 4 * REPLAY_SIGNATURE_BYTES));
            assert!(work.key_search_comparisons <= 12); certificates_checked += 1;
            for label in [b"a".as_slice(), b"b", b"c", b"absent"] {
                let cp = trusted.checkpoint(); let history = server.prove_history(cp.source_count, label).unwrap().0;
                let expected: Vec<_> = (0..cp.source_count).filter(|&i| match label { b"a" => i % 8 & 1 != 0,
                    b"b" => i % 8 & 2 != 0, b"c" => i % 8 & 4 != 0, _ => false }).collect();
                assert_eq!(trusted.verify_history(label, &history).unwrap().iter().map(|r| r.position).collect::<Vec<_>>(), expected);
                let latest = server.prove_latest(cp.source_count, label).unwrap().0;
                assert_eq!(trusted.verify_latest(label, &latest).unwrap().map(|r| r.position), expected.last().copied());
                assert!(trusted.verify_suffix_absence(label, cp.source_count, &latest)); history_checked += 1;
                if cp.source_count > 0 { let proof = server.prove_source(cp.source_count, 0).unwrap();
                    assert!(trusted.verify_source(0, &input(0), &proof.hashes)); assert!(!trusted.verify_source(0, &input(1), &proof.hashes)); }
            }
            trusted
        }).collect();
        for (j, new) in trusted.iter().enumerate() { for old in &trusted[..=j] {
            assert!(old.verify_extension(new, &server.prove_extension(old.checkpoint().source_count, new.checkpoint().source_count).unwrap())); extensions += 1;
        } }
        assert_eq!(server.memory(), retained);
        assert_eq!(sessions[0].attest(&p, certificates[1].checkpoint, &certificates[1].source_signature), Err(CertificationError::ReplayMismatch));
    }
    assert_eq!((certificates_checked, history_checked, extensions), (12, 48, 30));
    assert!(source_messages.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn raw_certificates_reject_mutations_role_swaps_and_legacy_or_other_backend_signatures() {
    let keys: Vec<_> = (41..46).map(key).collect(); let mut all = Vec::new(); let mut rejected = 0;
    for profile in profiles() {
        let ctx = context(profile); let p = policy(ctx, &keys); let mut sessions = sessions(&p, &keys);
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap();
        for i in 0..7 { advance(&mut server, &mut sessions, &input(i)); }
        let cp = server.checkpoint(7).unwrap(); let good = certificate(&p, &keys[0], &sessions, cp); assert!(p.authenticate(&good).is_ok());
        for change in 0..19 {
            let mut bad = good.clone(); match change {
                0 => bad.policy_id[0] ^= 1, 1 => bad.checkpoint.source_count += 1,
                2 => bad.checkpoint.source_root[0] ^= 1, 3 => bad.checkpoint.index.count += 1,
                4 => bad.checkpoint.index.root[0] ^= 1, 5 => bad.checkpoint.context.mapper_id[0] ^= 1,
                6 => bad.checkpoint.context.source_format[0] ^= 1, 7 => bad.checkpoint.context.source_id[0] ^= 1,
                8 => bad.checkpoint.context.profile = RawIndexProfile::Compact { density: 8, max_keys: 3, base_height: 1 },
                9 => bad.source_signature[0] ^= 1, 10 => { bad.source_signature.pop(); },
                11 => bad.attestations[0].signature[0] ^= 1, 12 => { bad.attestations[0].signature.pop(); },
                13 => bad.attestations[0] = bad.attestations[1].clone(), 14 => { bad.attestations.pop(); },
                15 => bad.attestations.push(bad.attestations[0].clone()),
                16 => { bad.attestations[0].signer = [255; 32]; bad.attestations.sort_by_key(|v| v.signer); },
                17 => bad.attestations.reverse(), _ => bad.source_signature = bad.attestations[0].signature.clone(),
            }
            assert!(p.authenticate(&bad).is_err(), "{profile:?} mutation {change}"); rejected += 1;
        }
        let legacy_context = ProjectionContext { source_id: ctx.source_id, source_format: ctx.source_format, mapper_id: ctx.mapper_id, base_height: 0 };
        let mut bad = good.clone(); bad.source_signature = sign_native_source(&keys[0], &legacy_context, &cp.source()).unwrap();
        assert_eq!(p.authenticate(&bad).err(), Some(CertificationError::InvalidSourceSignature));
        assert_eq!(sessions[0].attest(&p, cp, &bad.source_signature), Err(CertificationError::InvalidSourceSignature));
        // Sign the exact new payload under the old protocol's literal domain.
        // All other bytes and keys stay fixed: domain separation alone rejects it.
        let current = replay_message(p.id(), cp); let payload = &current[b"ats-raw/semantic-replay/ml-dsa-44/v1\0".len()..];
        let mut legacy = b"ats-counter/semantic-replay/ml-dsa-44/v1\0".to_vec(); legacy.extend(payload);
        let signer = good.attestations[0].signer; let signing_key = keys.iter().find(|key| public(key).id() == signer).unwrap();
        let mut bad = good.clone(); bad.attestations[0].signature = sign(signing_key, &legacy).unwrap();
        assert_eq!(p.authenticate(&bad).err(), Some(CertificationError::InvalidReplaySignature));
        bad.attestations[0].signature = sign_raw_source(signing_key, ctx, cp.source()).unwrap();
        assert_eq!(p.authenticate(&bad).err(), Some(CertificationError::InvalidReplaySignature));
        let other = RawReplayPolicy::new(ctx, public(&keys[0]), keys[1..].iter().map(public).collect(), 0, 3).unwrap();
        assert_eq!(sessions[0].attest(&other, cp, &good.source_signature), Err(CertificationError::WrongPolicy));
        let mut bad = good.clone(); bad.policy_id = other.id();
        assert_eq!(other.authenticate(&bad).err(), Some(CertificationError::InvalidReplaySignature));
        all.push((p, good));
    }
    assert_eq!(rejected, 57);
    for (i, (p, good)) in all.iter().enumerate() { for (j, (_, other)) in all.iter().enumerate() { if i != j {
        assert_eq!(p.authenticate(other).err(), Some(CertificationError::WrongPolicy));
        let mut replay = good.clone(); replay.attestations = other.attestations.clone();
        assert_eq!(p.authenticate(&replay).err(), Some(CertificationError::InvalidReplaySignature));
        // Source-only signatures are intentionally backend-independent.
        replay = good.clone(); replay.source_signature = other.source_signature.clone(); assert!(p.authenticate(&replay).is_ok());
    } } }
}

#[test]
fn raw_signers_refuse_authentic_source_false_indexes_and_remain_poisoned() {
    let keys: Vec<_> = (41..46).map(key).collect();
    for profile in profiles() {
        let ctx = context(profile); let p = policy(ctx, &keys);
        let mut honest = sessions(&p, &keys); let mut malicious = RawSigningSession::new(&p, keys[4].clone(), Mapper { wrong: true }).unwrap();
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: true }).unwrap();
        let mut honest_source = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap();
        for i in 0..2 {
            server.append(&input(i), seed).unwrap(); honest_source.append(&input(i), seed).unwrap();
            let cp = server.checkpoint(i + 1).unwrap(); let transcript = server.transcript(i + 1).unwrap().0;
            malicious.advance(&input(i), &transcript, cp).unwrap();
            assert_eq!(cp.source(), honest_source.checkpoint(i + 1).unwrap().source());
            for signer in &mut honest {
                let result = signer.advance(&input(i), &transcript, cp);
                if i == 0 { assert_eq!(result.unwrap(), cp); } else { assert!(result.is_err()); assert_eq!(signer.last_advance_work(), None); }
            }
        }
        let cp = server.checkpoint(2).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap();
        let false_proof = server.prove_history(2, b"a").unwrap().0;
        assert_eq!(verify_raw_history(ctx, cp, b"a", &false_proof), Some(&[][..]));
        assert_eq!(honest_source.prove_history(2, b"a").unwrap().0.records.len(), 1);
        for signer in &mut honest {
            assert_eq!(signer.attest(&p, cp, &source_signature), Err(CertificationError::Projection(ProjectionError::Failed)));
            assert_eq!(signer.checkpoint(), Err(CertificationError::Projection(ProjectionError::Failed)));
            assert_eq!(signer.advance(&input(1), &server.transcript(2).unwrap().0, cp), Err(CertificationError::Projection(ProjectionError::Failed)));
        }
        let vote = malicious.attest(&p, cp, &source_signature).unwrap();
        let mut certificate = RawReplayCertificate { policy_id: p.id(), checkpoint: cp, source_signature, attestations: vec![vote.clone()] };
        assert_eq!(p.authenticate(&certificate).err(), Some(CertificationError::InvalidQuorum));
        certificate.attestations = vec![vote; 3];
        assert_eq!(p.authenticate(&certificate).err(), Some(CertificationError::InvalidQuorum));
    }
}

fn perfect_seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut bytes = b"perfect-protocol-fixture/".to_vec();
    for n in [interval.start, interval.height as usize, attempt] { bytes.extend((n as u64).to_be_bytes()); }
    Some(Sha256::digest(bytes).into())
}

#[test]
fn raw_perfect_current_signers_bind_profiles_and_verify_decoded_historical_certificates() {
    use crate::{RawWireMessage, encode_raw_message, decode_raw_message};
    let keys: Vec<_> = (41..46).map(key).collect();
    let (mut certificates, mut queries, mut suffixes, mut extensions, mut advances) = (0, 0, 0, 0, 0);
    for (max_keys, failure_bits) in [(2, 1), (3, 32), (4, 128)] {
        let ctx = context(RawIndexProfile::Perfect { max_keys, failure_bits }); let p = policy(ctx, &keys);
        let mut roster: Vec<_> = keys[1..].iter().map(public).collect(); roster.sort_by_key(ReplayPublicKey::id);
        let mut literal = b"ats-raw/replay-policy/ml-dsa-44/v1\0".to_vec(); literal.extend(encoded_context(ctx)); literal.extend(public(&keys[0]).as_bytes());
        for n in [4u64, 1, 3] { literal.extend(n.to_be_bytes()); } for k in &roster { literal.extend(k.as_bytes()); }
        assert_eq!(p.id(), Hash::from(Sha256::digest(literal)));
        let mut signers: Vec<_> = keys[1..4].iter().map(|k| RawStreamingPerfectSigningSession::new(&p, k.clone(), Mapper { wrong: false }).unwrap()).collect();
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap(); let mut saved = Vec::new();
        for count in 0..=17 {
            if count > 0 {
                server.append_perfect(&input(count - 1), perfect_seed).unwrap(); let cp = server.checkpoint(count).unwrap();
                let ts = server.perfect_transcript(count).unwrap().0;
                let message = decode_raw_message(&encode_raw_message(&RawWireMessage::PerfectTranscript(ts.clone())).unwrap()).unwrap();
                let RawWireMessage::PerfectTranscript(decoded) = message else { unreachable!() }; assert_eq!(decoded, ts);
                for signer in &mut signers {
                    assert_eq!(signer.advance(&input(count - 1), &decoded, cp).unwrap(), cp); advances += 1;
                    let work = signer.last_advance_work().unwrap(); assert!(work.perfect_service_steps as u128 <= work.perfect_service_bound);
                    assert_eq!(work.projection.events, decoded.len()); assert!(signer.replay_memory().index.heights > 0);
                }
            }
            if [0, 1, 7, 17].contains(&count) {
                let cp = server.checkpoint(count).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap();
                let mut literal = b"ats-raw/semantic-replay/ml-dsa-44/v1\0".to_vec(); literal.extend(p.id()); literal.extend(encoded_context(ctx));
                literal.extend((count as u64).to_be_bytes()); literal.extend(cp.source_root);
                literal.extend((cp.index.count as u64).to_be_bytes()); literal.extend(cp.index.root);
                assert_eq!(replay_message(p.id(), cp), literal);
                let mut old_ctx = ctx; old_ctx.profile = RawIndexProfile::Persistent;
                assert_eq!(source_message(ctx, cp.source()), source_message(old_ctx, cp.source()));
                let mut attestations: Vec<_> = signers.iter().map(|s| s.attest(&p, cp, &source_signature).unwrap()).collect(); attestations.sort_by_key(|v| v.signer);
                let cert = RawReplayCertificate { policy_id: p.id(), checkpoint: cp, source_signature, attestations };
                let bytes = encode_raw_message(&RawWireMessage::Certificate(cert.clone())).unwrap(); assert_eq!(bytes.len(), 10037);
                let RawWireMessage::Certificate(decoded) = decode_raw_message(&bytes).unwrap() else { unreachable!() }; assert_eq!(cert, decoded);
                let (verified, work) = p.authenticate(&decoded).unwrap();
                assert_eq!((work.source_signature_checks, work.replay_signature_checks, work.signature_bytes), (1, 3, 4 * REPLAY_SIGNATURE_BYTES));
                saved.push((decoded, verified)); certificates += 1;
            }
        }
        for (certificate, verified) in &saved {
            let cp = certificate.checkpoint; let count = cp.source_count;
            assert_eq!(p.authenticate(certificate).unwrap().0, *verified);
            for (label, mask) in [(b"a".as_slice(), 1), (b"b".as_slice(), 2), (b"c".as_slice(), 4), (b"absent".as_slice(), 0)] {
                let expected: Vec<_> = (0..count).filter(|i| (i % 8) & mask != 0).collect();
                let history = server.prove_history(count, label).unwrap().0;
                let RawWireMessage::History(history) = decode_raw_message(&encode_raw_message(&RawWireMessage::History(history)).unwrap()).unwrap() else { unreachable!() };
                assert_eq!(verified.verify_history(label, &history).unwrap().iter().map(|r| r.position).collect::<Vec<_>>(), expected);
                let latest = server.prove_latest(count, label).unwrap().0;
                let RawWireMessage::Latest(latest) = decode_raw_message(&encode_raw_message(&RawWireMessage::Latest(latest)).unwrap()).unwrap() else { unreachable!() };
                assert_eq!(verified.verify_latest(label, &latest).unwrap().map(|r| r.position), expected.last().copied()); queries += 1;
                for start in [0, count / 2, count, count + 1] {
                    assert_eq!(verified.verify_suffix_absence(label, start, &latest), start <= count && expected.last().is_none_or(|&i| i < start)); suffixes += 1;
                }
            }
            for (_, new) in &saved {
                if new.checkpoint().source_count < count { continue; }
                let proof = server.prove_extension(count, new.checkpoint().source_count).unwrap();
                let RawWireMessage::Extension(proof) = decode_raw_message(&encode_raw_message(&RawWireMessage::Extension(proof)).unwrap()).unwrap() else { unreachable!() };
                assert!(verified.verify_extension(new, &proof)); extensions += 1;
            }
            if count < server.len() { assert_eq!(signers[0].attest(&p, cp, &certificate.source_signature), Err(CertificationError::ReplayMismatch)); }
        }
        let cp = server.checkpoint(17).unwrap(); let current = &saved.last().unwrap().0;
        assert_eq!(signers[0].attest(&p, cp, &[]), Err(CertificationError::InvalidSourceSignature));
        let wrong = policy(context(RawIndexProfile::Perfect { max_keys, failure_bits: failure_bits + 1 }), &keys);
        assert_eq!(wrong.authenticate(current).err(), Some(CertificationError::WrongPolicy));
        assert_eq!(signers[0].attest(&wrong, cp, &current.source_signature), Err(CertificationError::WrongPolicy));
        assert_eq!(RawStreamingPerfectSigningSession::new(&p, keys[0].clone(), Mapper { wrong: false }).err(), Some(CertificationError::UnknownSigner));
        for change in 0..7 {
            let mut bad = current.clone();
            match change {
                0 => bad.checkpoint.index.root[0] ^= 1, 1 => bad.checkpoint.context.profile = RawIndexProfile::Persistent,
                2 => bad.source_signature[0] ^= 1, 3 => bad.attestations[0].signature[0] ^= 1,
                4 => { bad.attestations.pop(); }, 5 => bad.attestations[1] = bad.attestations[0].clone(), _ => bad.policy_id[0] ^= 1,
            }
            assert!(p.authenticate(&bad).is_err());
        }
    }
    assert_eq!((certificates, queries, suffixes, extensions, advances), (12, 48, 192, 30, 153));
}

#[test]
fn raw_perfect_signers_refuse_authentic_source_false_mapping_and_stay_poisoned() {
    let keys: Vec<_> = (41..46).map(key).collect(); let ctx = context(RawIndexProfile::Perfect { max_keys: 2, failure_bits: 1 }); let p = policy(ctx, &keys);
    let mut producer = RawLogArchive::new(ctx, Mapper { wrong: true }).unwrap();
    let mut honest = RawStreamingPerfectSigningSession::new(&p, keys[1].clone(), Mapper { wrong: false }).unwrap();
    let mut dishonest = RawStreamingPerfectSigningSession::new(&p, keys[4].clone(), Mapper { wrong: true }).unwrap();
    for i in 0..2 {
        producer.append_perfect(&input(i), perfect_seed).unwrap(); let cp = producer.checkpoint(i + 1).unwrap(); let ts = producer.perfect_transcript(i + 1).unwrap().0;
        assert_eq!(dishonest.advance(&input(i), &ts, cp).unwrap(), cp);
        let result = honest.advance(&input(i), &ts, cp);
        if i == 0 { assert_eq!(result.unwrap(), cp); } else { assert!(result.is_err()); assert_eq!(honest.last_advance_work(), None); }
    }
    let cp = producer.checkpoint(2).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap(); p.source(cp, &source_signature).unwrap();
    let false_proof = producer.prove_history(2, b"a").unwrap().0; assert_eq!(verify_raw_history(ctx, cp, b"a", &false_proof), Some(&[][..]));
    assert_eq!(honest.attest(&p, cp, &source_signature), Err(CertificationError::Projection(ProjectionError::Failed)));
    assert_eq!(honest.advance(&input(1), &producer.perfect_transcript(2).unwrap().0, cp), Err(CertificationError::Projection(ProjectionError::Failed)));
    let vote = dishonest.attest(&p, cp, &source_signature).unwrap();
    let mut cert = RawReplayCertificate { policy_id: p.id(), checkpoint: cp, source_signature, attestations: vec![vote.clone()] };
    assert_eq!(p.authenticate(&cert).err(), Some(CertificationError::InvalidQuorum)); cert.attestations = vec![vote; 3];
    assert_eq!(p.authenticate(&cert).err(), Some(CertificationError::InvalidQuorum));
}

#[path = "raw_set_chain_certification_tests.rs"]
mod set_chain;

#[path = "raw_capped_certification_tests.rs"]
mod capped;
