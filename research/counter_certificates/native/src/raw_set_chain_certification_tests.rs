use super::*;
fn set_seed(interval: Interval, attempt: usize) -> Option<Hash> { Some(crate::set_chain_oracle::seed(interval, attempt)) }

#[test]
fn raw_set_chain_current_signers_bind_profiles_and_verify_decoded_historical_certificates() {
    use crate::{RawWireMessage, encode_raw_message, decode_raw_message};
    let keys: Vec<_> = (41..46).map(key).collect();
    let (mut certificates, mut queries, mut suffixes, mut extensions, mut advances) = (0, 0, 0, 0, 0);
    for failure_bits in [1, 128, 65535] {
        let ctx = context(RawIndexProfile::SetChain { failure_bits }); let p = policy(ctx, &keys);
        let mut roster: Vec<_> = keys[1..].iter().map(public).collect(); roster.sort_by_key(ReplayPublicKey::id);
        let mut literal = b"ats-raw/replay-policy/ml-dsa-44/v1\0".to_vec(); literal.extend(encoded_context(ctx)); literal.extend(public(&keys[0]).as_bytes());
        for n in [4u64, 1, 3] { literal.extend(n.to_be_bytes()); } for k in &roster { literal.extend(k.as_bytes()); }
        assert_eq!(p.id(), Hash::from(Sha256::digest(literal)));
        let mut signers: Vec<_> = keys[1..4].iter().map(|k| RawStreamingSetChainSigningSession::new(&p, k.clone(), Mapper { wrong: false }).unwrap()).collect();
        let mut server = RawLogArchive::new(ctx, Mapper { wrong: false }).unwrap(); let mut saved = Vec::new();
        for count in 0..=17 {
            if count > 0 {
                server.append_set_chain(&input(count - 1), set_seed).unwrap(); let cp = server.checkpoint(count).unwrap();
                let ts = server.set_chain_transcript(count).unwrap().0;
                let message = decode_raw_message(&encode_raw_message(&RawWireMessage::SetChainTranscript(ts.clone())).unwrap()).unwrap();
                let RawWireMessage::SetChainTranscript(decoded) = message else { unreachable!() }; assert_eq!(decoded, ts);
                for signer in &mut signers {
                    assert_eq!(signer.advance(&input(count - 1), &decoded, cp).unwrap(), cp); advances += 1;
                    let work = signer.last_advance_work().unwrap(); assert!(work.index.set_chain_service_steps as u128 <= work.index.set_chain_service_bound);
                    assert_eq!(work.projection.events, decoded.len()); assert!(signer.replay_memory().index.control.height_rows > 0);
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
                let bytes = encode_raw_message(&RawWireMessage::Certificate(cert.clone())).unwrap(); assert_eq!(bytes.len(), 10036);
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
            for position in 0..count {
                let proof = server.prove_source(count, position).unwrap();
                assert!(verified.verify_source(position, &input(position), &proof.hashes));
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
        let wrong = policy(context(RawIndexProfile::SetChain { failure_bits: if failure_bits == 65535 { 65534 } else { failure_bits + 1 } }), &keys);
        assert_eq!(wrong.authenticate(current).err(), Some(CertificationError::WrongPolicy));
        assert_eq!(signers[0].attest(&wrong, cp, &current.source_signature), Err(CertificationError::WrongPolicy));
        assert_eq!(RawStreamingSetChainSigningSession::new(&p, keys[0].clone(), Mapper { wrong: false }).err(), Some(CertificationError::UnknownSigner));
        for change in 0..7 {
            let mut bad = current.clone();
            match change {
                0 => bad.checkpoint.index.root[0] ^= 1, 1 => bad.checkpoint.context.profile = RawIndexProfile::Persistent,
                2 => bad.source_signature[0] ^= 1, 3 => bad.attestations[0].signature[0] ^= 1,
                4 => { bad.attestations.pop(); }, 5 => bad.attestations[1] = bad.attestations[0].clone(), _ => bad.policy_id[0] ^= 1,
            }
            assert!(p.authenticate(&bad).is_err());
        }
        server.append_set_chain(&input(17), set_seed).unwrap(); let next = server.checkpoint(18).unwrap();
        let mut bad = server.set_chain_transcript(18).unwrap().0; bad[0].checkpoint.root[0] ^= 1;
        assert!(signers[0].advance(&input(17), &bad, next).is_err()); assert!(signers[0].last_advance_work().is_none());
        assert_eq!(signers[0].checkpoint().err(), Some(CertificationError::Projection(ProjectionError::Failed)));
        assert_eq!(signers[0].attest(&p, cp, &current.source_signature).err(), Some(CertificationError::Projection(ProjectionError::Failed)));
        // Previously authenticated historical certificates survive later local failure.
        for (cert, verified) in &saved { assert_eq!(p.authenticate(cert).unwrap().0, *verified); }
    }
    assert_eq!((certificates, queries, suffixes, extensions, advances), (12, 48, 192, 30, 153));
}

#[test]
fn raw_set_chain_signers_refuse_authentic_source_false_mapping_and_stay_poisoned() {
    let keys: Vec<_> = (41..46).map(key).collect(); let ctx = context(RawIndexProfile::SetChain { failure_bits: 1 }); let p = policy(ctx, &keys);
    let mut producer = RawLogArchive::new(ctx, Mapper { wrong: true }).unwrap();
    let mut honest = RawStreamingSetChainSigningSession::new(&p, keys[1].clone(), Mapper { wrong: false }).unwrap();
    let mut dishonest = RawStreamingSetChainSigningSession::new(&p, keys[4].clone(), Mapper { wrong: true }).unwrap();
    for i in 0..2 {
        producer.append_set_chain(&input(i), set_seed).unwrap(); let cp = producer.checkpoint(i + 1).unwrap(); let ts = producer.set_chain_transcript(i + 1).unwrap().0;
        assert_eq!(dishonest.advance(&input(i), &ts, cp).unwrap(), cp);
        let result = honest.advance(&input(i), &ts, cp);
        if i == 0 { assert_eq!(result.unwrap(), cp); } else { assert!(result.is_err()); assert_eq!(honest.last_advance_work(), None); }
    }
    let cp = producer.checkpoint(2).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap(); p.source(cp, &source_signature).unwrap();
    let false_proof = producer.prove_history(2, b"a").unwrap().0; assert_eq!(verify_raw_history(ctx, cp, b"a", &false_proof), Some(&[][..]));
    assert_eq!(honest.attest(&p, cp, &source_signature), Err(CertificationError::Projection(ProjectionError::Failed)));
    assert_eq!(honest.advance(&input(1), &producer.set_chain_transcript(2).unwrap().0, cp), Err(CertificationError::Projection(ProjectionError::Failed)));
    let vote = dishonest.attest(&p, cp, &source_signature).unwrap();
    let mut cert = RawReplayCertificate { policy_id: p.id(), checkpoint: cp, source_signature, attestations: vec![vote.clone()] };
    assert_eq!(p.authenticate(&cert).err(), Some(CertificationError::InvalidQuorum)); cert.attestations = vec![vote; 3];
    assert_eq!(p.authenticate(&cert).err(), Some(CertificationError::InvalidQuorum));
}
