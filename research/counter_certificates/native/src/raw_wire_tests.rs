use super::*;
use crate::raw_test_oracle::{Mapper, context, profiles, fixture};
use crate::compact_oracle::{seed, events, Oracle};
use ml_dsa::Keypair;

fn round_trip(message: RawWireMessage) -> RawWireMessage {
    let bytes = encode_raw_message(&message).unwrap(); let decoded = decode_raw_message(&bytes).unwrap();
    assert_eq!(decoded, message); assert_eq!(encode_raw_message(&decoded).unwrap(), bytes); decoded
}
fn number(bytes: &mut Vec<u8>, value: u64) { bytes.extend(value.to_be_bytes()); }

#[test]
fn wire_literal_encodings_are_independent_and_reject_incomplete_or_extra_input() {
    let history = RawWireMessage::History(RawHistoryProof {
        index: RawIndexHistoryProof::Compact(CompactHistoryProof { roots: vec![CompactQueryProof::Leaf(Event { key: [1; 32], record: [2; 32] })] }),
        records: vec![RawRecordResult { position: 5, ordinal: 2, leaf_input: vec![0, 255, 7] }],
    });
    let mut first = b"ATSRAW01".to_vec(); first.extend([0, 0]); number(&mut first, 1); first.push(0); first.extend([1; 32]); first.extend([2; 32]);
    number(&mut first, 1); number(&mut first, 5); number(&mut first, 2); number(&mut first, 3); first.extend([0, 255, 7]);
    assert_eq!(first.len(), 118); assert_eq!(encode_raw_message(&history).unwrap(), first); assert_eq!(decode_raw_message(&first).unwrap(), history);
    let latest = RawWireMessage::Latest(RawLatestProof {
        index: RawIndexLatestProof::Persistent(BaselineLatestProof { map: MapProof {
            terminal: Some(([3; 32], HistoryValue { count: 2, head: [4; 32], last: Occurrence { position: 7, record: [5; 32] } })),
            path: vec![MapStep { bit: 9, sibling: [6; 32] }],
        }, chronology: [7; 32] }), record: Some(RawRecordResult { position: 4, ordinal: 1, leaf_input: vec![5] }),
    });
    let mut second = b"ATSRAW01".to_vec(); second.extend([1, 1, 1]); second.extend([3; 32]); number(&mut second, 2);
    second.extend([4; 32]); number(&mut second, 7); second.extend([5; 32]); number(&mut second, 1);
    second.extend(9u16.to_be_bytes()); second.extend([6; 32]); second.extend([7; 32]); second.push(1);
    number(&mut second, 4); number(&mut second, 1); number(&mut second, 1); second.push(5);
    assert_eq!(second.len(), 223); assert_eq!(encode_raw_message(&latest).unwrap(), second); assert_eq!(decode_raw_message(&second).unwrap(), latest);
    for bytes in [&first, &second] {
        for length in 0..bytes.len() { assert!(decode_raw_message(&bytes[..length]).is_err()); }
        let mut bad = bytes.clone(); bad.push(0); assert_eq!(decode_raw_message(&bad), Err(WireError::Trailing));
        for position in [0, 8, 9] { let mut bad = bytes.clone(); bad[position] = 255; assert_eq!(decode_raw_message(&bad), Err(WireError::Tag)); }
        for position in 0..bytes.len() { for delta in [1, 2, 128, 255] {
            let mut changed = bytes.clone(); changed[position] ^= delta;
            if let Ok(parsed) = decode_raw_message(&changed) {
                // Unknown semantic values may parse, but accepted syntax has
                // exactly one byte encoding: no ignored or normalized fields.
                assert_eq!(encode_raw_message(&parsed).unwrap(), changed);
            }
        } }
    }
    let mut bad = first.clone(); bad[18] = 255; assert_eq!(decode_raw_message(&bad), Err(WireError::Tag));
    for start in [10, 83, 107] { let mut bad = first.clone(); bad[start..start + 8].copy_from_slice(&u64::MAX.to_be_bytes()); assert!(matches!(decode_raw_message(&bad), Err(WireError::Length | WireError::Integer))); }
    let mut bad = second; bad[10] = 255; assert_eq!(decode_raw_message(&bad), Err(WireError::Tag));
    // An attacker cannot grow a recursive Split spine past the index word width.
    let mut nested = b"ATSRAW01".to_vec(); nested.extend([0, 0]); number(&mut nested, 1);
    for _ in 0..=usize::BITS { nested.push(6); nested.extend([0; 32]); }
    nested.push(0); nested.extend([0; 64]);
    for _ in 0..=usize::BITS { nested.push(0); nested.extend([0; 64]); } number(&mut nested, 0);
    assert_eq!(decode_raw_message(&nested), Err(WireError::Depth));
    let leaf = CompactQueryProof::Leaf(Event { key: [0; 32], record: [0; 32] }); let mut node = leaf.clone();
    for _ in 0..=usize::BITS { node = CompactQueryProof::Split { header: [0; 32], left: Box::new(node), right: Box::new(leaf.clone()) }; }
    let nested = RawWireMessage::History(RawHistoryProof { index: RawIndexHistoryProof::Compact(CompactHistoryProof { roots: vec![node] }), records: Vec::new() });
    assert_eq!(encode_raw_message(&nested), Err(WireError::Depth));
    assert_eq!(<usize as Wire>::MIN, 8); assert_eq!(<MapStep as Wire>::MIN, 34); assert_eq!(<WideCounterRoot as Wire>::MIN, 52);
}

#[test]
fn wire_decoded_raw_proofs_preserve_original_queries_and_extensions() {
    let mut queries = 0; let mut extensions = 0;
    for profile in profiles() {
        let ctx = context(profile); let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        let fixtures: Vec<_> = (0..17).map(fixture).collect();
        for f in &fixtures { archive.append(&f.raw, |i| seed(i, false)).unwrap(); }
        for count in 0..=17 {
            let cp = archive.checkpoint(count).unwrap();
            for label in [b"hot".as_slice(), b"a", b"", &[255, 0], b"z\x07", b"missing"] {
                let expected = crate::raw_test_oracle::history(&fixtures[..count], label);
                let RawWireMessage::History(history) = round_trip(RawWireMessage::History(archive.prove_history(count, label).unwrap().0)) else { unreachable!() };
                assert_eq!(verify_raw_history(ctx, cp, label, &history), Some(expected.as_slice()));
                let RawWireMessage::Latest(latest) = round_trip(RawWireMessage::Latest(archive.prove_latest(count, label).unwrap().0)) else { unreachable!() };
                assert_eq!(verify_raw_latest(ctx, cp, label, &latest), Some(expected.last()));
                assert!(verify_raw_suffix_absence(ctx, cp, label, count, &latest)); queries += 1;
            }
            for old in 0..=count {
                let RawWireMessage::Extension(proof) = round_trip(RawWireMessage::Extension(archive.prove_extension(old, count).unwrap())) else { unreachable!() };
                assert!(verify_raw_extension(ctx, archive.checkpoint(old).unwrap(), cp, &proof)); extensions += 1;
            }
        }
    }
    assert_eq!((queries, extensions), (432, 684));
}

fn variants(node: &CompactQueryProof, seen: &mut [bool; 12]) {
    let slot = match node {
        CompactQueryProof::Leaf(_) => 0, CompactQueryProof::Pair(_) => 1, CompactQueryProof::Dense { .. } => 2,
        CompactQueryProof::Small { .. } => 3, CompactQueryProof::Zero { .. } => 4,
        CompactQueryProof::Group { claim, .. } => {
            let birth = match &claim.certificate {
                CompactGroupCertificate::Local(_) => 7,
                CompactGroupCertificate::Remote { birth, .. } => match birth {
                    CompactBirth::Leaf => 8, CompactBirth::Dense { .. } => 9, CompactBirth::Small(_) => 10, CompactBirth::Large { .. } => 11,
                },
            }; seen[birth] = true; 5
        }
        CompactQueryProof::Split { left, right, .. } => { variants(left, seen); variants(right, seen); 6 }
    }; seen[slot] = true;
}

#[test]
fn wire_preserves_every_compact_query_and_remote_birth_form() {
    let mut seen = [false; 12]; let mut checks = 0;
    for zero in [false, true] { for pattern in 0..9 {
        let oracle = Oracle::new(3, 2, events(pattern, 65), zero); let mut archive = CompactArchive::new(oracle.context);
        for &event in &oracle.events { archive.append(event, |i| seed(i, zero)).unwrap(); }
        for count in [1, 2, 8, 16, 33, 64, 65] { for label in [0, 1, 2, 3, 6, 10, 100, 999] {
            let key = crate::compact_oracle::key(label); let cp = archive.checkpoint(count).unwrap(); let expected = oracle.history(count, key);
            let history = archive.prove_history(count, &key).unwrap().0;
            for root in &history.roots { variants(root, &mut seen); }
            // Digest fixtures exercise even forms that the reserved raw marker
            // makes rare or unreachable for ordinary external raw-label queries.
            let RawWireMessage::History(decoded) = round_trip(RawWireMessage::History(RawHistoryProof { index: RawIndexHistoryProof::Compact(history), records: Vec::new() })) else { unreachable!() };
            let RawIndexHistoryProof::Compact(decoded) = decoded.index else { unreachable!() };
            assert_eq!(verify_compact_history(oracle.context, cp, &key, &decoded), Some(expected.clone()));
            let summary = archive.prove_summary(count, &key).unwrap().0;
            let RawWireMessage::Latest(decoded) = round_trip(RawWireMessage::Latest(RawLatestProof { index: RawIndexLatestProof::Compact(summary), record: None })) else { unreachable!() };
            let RawIndexLatestProof::Compact(decoded) = decoded.index else { unreachable!() };
            assert_eq!(verify_compact_latest(oracle.context, cp, &key, &decoded), Some(expected.last().copied())); checks += 1;
        } }
    } }
    assert_eq!(seen, [true; 12]); assert_eq!(checks, 1008);
}

#[test]
fn wire_certificates_authenticate_after_decoding_and_charge_all_metadata() {
    let keys: Vec<_> = (77..82u8).map(|i| ReplaySigningKey::from_seed(&[i; 32].into())).collect();
    let public = |key: &ReplaySigningKey| ReplayPublicKey::from_verifying_key(&key.verifying_key());
    for profile in profiles() {
        let ctx = context(profile); let policy = RawReplayPolicy::new(ctx, public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 3).unwrap();
        let mut sessions: Vec<_> = keys[1..4].iter().map(|key| RawSigningSession::new(&policy, key.clone(), Mapper).unwrap()).collect();
        let mut archive = RawLogArchive::new(ctx, Mapper).unwrap();
        for i in 0..7 {
            let raw = fixture(i).raw; archive.append(&raw, |i| seed(i, false)).unwrap();
            let cp = archive.checkpoint(i + 1).unwrap(); let transcript = archive.transcript(i + 1).unwrap().0;
            for session in &mut sessions { session.advance(&raw, &transcript, cp).unwrap(); }
        }
        let cp = archive.checkpoint(7).unwrap(); let source_signature = sign_raw_source(&keys[0], ctx, cp.source()).unwrap();
        let mut attestations: Vec<_> = sessions.iter().map(|s| s.attest(&policy, cp, &source_signature).unwrap()).collect(); attestations.sort_by_key(|v| v.signer);
        let message = RawWireMessage::Certificate(RawReplayCertificate { policy_id: policy.id(), checkpoint: cp, source_signature, attestations });
        let bytes = encode_raw_message(&message).unwrap(); assert_eq!(bytes.len(), if matches!(profile, RawIndexProfile::Persistent) { 10034 } else { 10040 });
        let RawWireMessage::Certificate(decoded) = round_trip(message) else { unreachable!() };
        let (trusted, work) = policy.authenticate(&decoded).unwrap(); assert_eq!(work.signature_bytes, 9680);
        let RawWireMessage::Latest(latest) = round_trip(RawWireMessage::Latest(archive.prove_latest(7, b"hot").unwrap().0)) else { unreachable!() };
        assert_eq!(trusted.verify_latest(b"hot", &latest).unwrap().unwrap().position, 6);
        let mut bad = decoded.clone(); bad.attestations[0].signature[0] ^= 1;
        let RawWireMessage::Certificate(bad) = round_trip(RawWireMessage::Certificate(bad)) else { unreachable!() };
        assert!(policy.authenticate(&bad).is_err()); // Valid syntax never replaces authentication.
        let mut bad = bytes.clone(); bad[9 + 32 + 96] = 255; assert_eq!(decode_raw_message(&bad).err(), Some(WireError::Tag));
        // Every truncated signature/certificate suffix is rejected before auth.
        for length in [bytes.len() - 1, bytes.len() - 2420, 9, 41, 140] { assert!(decode_raw_message(&bytes[..length]).is_err()); }
    }
}
