//! Real wire bytes and structural work; no timing or sampling claim.
use ats_counter_certificates_research::*;
use sha2::{Digest, Sha256};
use std::fmt::Write;
#[path = "support/raw_query_fixture.rs"] mod fixture;
#[path = "support/raw_query_shape.rs"] mod shape;
use fixture::{Mapper, labels, raw, seed};
use shape::{Shape, Work};

fn hex(bytes: &[u8]) -> String {
    let mut result = String::new(); for byte in bytes { write!(result, "{byte:02x}").unwrap(); } result
}
fn expected(prefix: usize, pattern: &str, label: u64) -> Vec<usize> {
    (0..prefix).filter(|&i| { let (ids, n) = labels(i, pattern); ids[..n].contains(&label) }).collect()
}
fn check_records<'a>(records: impl Iterator<Item = &'a RawRecordResult>, expected: &[usize], pattern: &str) -> String {
    let mut h = Sha256::new(); h.update(b"ats-raw-query/answer-fixture/v1\0"); h.update((expected.len() as u64).to_be_bytes());
    let mut count = 0;
    for record in records {
        assert_eq!(Some(&record.position), expected.get(count)); assert_eq!(record.leaf_input, raw(record.position, pattern));
        h.update((record.position as u64).to_be_bytes()); h.update((record.leaf_input.len() as u64).to_be_bytes()); h.update(&record.leaf_input);
        count += 1;
    }
    assert_eq!(count, expected.len()); hex(&h.finalize())
}
fn main() {
    let (backend, profile, pattern, count) = fixture::arguments(); assert_eq!(usize::BITS, 64);
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let mut archive = RawLogArchive::new(ctx, Mapper).unwrap(); let mut seed_calls = 0;
    let mut seed_fingerprint = Sha256::new(); seed_fingerprint.update(b"ats-raw-query/seed-transcript/v1\0");
    for i in 0..count {
        archive.append(&raw(i, pattern), |interval| {
            let value = seed(interval); seed_calls += 1;
            seed_fingerprint.update((interval.start as u64).to_be_bytes()); seed_fingerprint.update(interval.height.to_be_bytes());
            seed_fingerprint.update(value.encode()); value
        }).unwrap();
    }
    let mut prefixes = vec![0, count.min(1), count / 4, count / 2, count.saturating_sub(1), count];
    prefixes.sort_unstable(); prefixes.dedup();
    println!("{{\"kind\":\"setup\",\"backend\":\"{backend}\",\"pattern\":\"{pattern}\",\"raw_records\":{count},\"mapped_events\":{},\"seed_requests\":{seed_calls},\"seed_transcript_sha256\":\"{}\",\"prefixes\":{prefixes:?}}}",
        archive.event_len(), hex(&seed_fingerprint.finalize()));
    let mut queries = 0; let mut extensions = 0; let mut suffix_checks = 0;
    for &prefix in &prefixes {
        let cp = archive.checkpoint(prefix).unwrap();
        println!("{{\"kind\":\"checkpoint\",\"prefix\":{prefix},\"events\":{},\"source_root\":\"{}\",\"index_root\":\"{}\"}}",
            cp.index.count, hex(&cp.source_root), hex(&cp.index.root));
        let mut keys = vec![0, 17, 4095, prefix.saturating_sub(1) as u64, count.saturating_sub(1) as u64, u64::MAX];
        keys.sort_unstable(); keys.dedup();
        for label in keys {
            let query = label.to_be_bytes(); let positions = expected(prefix, pattern, label);
            for history in [true, false] {
                let (message, work) = if history {
                    let (proof, work) = archive.prove_history(prefix, &query).unwrap(); (RawWireMessage::History(proof), work)
                } else {
                    let (proof, work) = archive.prove_latest(prefix, &query).unwrap(); (RawWireMessage::Latest(proof), work)
                };
                let bytes = encode_raw_message(&message).unwrap(); let decoded = decode_raw_message(&bytes).unwrap();
                assert_eq!(decoded, message); assert_eq!(encode_raw_message(&decoded).unwrap(), bytes);
                let shape = Shape::inspect(&decoded); assert_eq!(shape.bytes, bytes.len()); shape.check_work(work, history);
                let mut thresholds = Vec::new(); let mut accepted_suffixes = 0;
                let answer_sha = match &decoded {
                    RawWireMessage::History(proof) => {
                        let records = verify_raw_history(ctx, cp, &query, proof).unwrap();
                        check_records(records.iter(), &positions, pattern)
                    }
                    RawWireMessage::Latest(proof) => {
                        let record = verify_raw_latest(ctx, cp, &query, proof).unwrap();
                        let last: Vec<_> = positions.last().copied().into_iter().collect();
                        let digest = check_records(record.into_iter(), &last, pattern);
                        thresholds.extend([0, prefix / 2, prefix]);
                        if let Some(&position) = positions.last() { thresholds.extend([position, position + 1]); }
                        thresholds.sort_unstable(); thresholds.dedup();
                        for &start in &thresholds {
                            let expected = positions.last().is_none_or(|&position| position < start);
                            assert_eq!(verify_raw_suffix_absence(ctx, cp, &query, start, proof), expected);
                            accepted_suffixes += usize::from(expected); suffix_checks += 1;
                        }
                        digest
                    }
                    _ => unreachable!(),
                };
                let mode = if history { "history" } else { "latest" };
                println!(concat!("{{\"kind\":\"query\",\"mode\":\"{}\",\"prefix\":{},\"label\":{},",
                    "\"answer_sha256\":\"{}\",\"wire_sha256\":\"{}\",\"shape\":{},\"work\":{},",
                    "\"suffix_thresholds\":{:?},\"accepted_suffixes\":{},\"round_trip_verified\":true}}"),
                    mode, prefix, label, answer_sha, hex(&Sha256::digest(&bytes)), shape, Work(work), thresholds, accepted_suffixes);
                queries += 1;
            }
        }
    }
    for &old in &prefixes { for &new in &prefixes { if old <= new {
        let message = RawWireMessage::Extension(archive.prove_extension(old, new).unwrap());
        let bytes = encode_raw_message(&message).unwrap(); let decoded = decode_raw_message(&bytes).unwrap();
        assert_eq!(decoded, message); assert_eq!(encode_raw_message(&decoded).unwrap(), bytes);
        let RawWireMessage::Extension(proof) = decoded else { unreachable!() };
        assert!(verify_raw_extension(ctx, archive.checkpoint(old).unwrap(), archive.checkpoint(new).unwrap(), &proof));
        let (old_roots, suffix_roots, merge_labels, extra) = match &proof.index {
            RawIndexExtensionProof::Perfect(_) | RawIndexExtensionProof::SetChain(_) | RawIndexExtensionProof::CappedChain(_) => panic!("frozen driver supports Compact/Persistent only"),
            RawIndexExtensionProof::Compact(p) => (p.old_roots.len(), p.suffix_roots.len(), p.merge_labels.len(), 24),
            RawIndexExtensionProof::Persistent(p) => (p.old_roots.len(), p.suffix_roots.len(), 0, 80),
        };
        assert_eq!(bytes.len(), 18 + 32 * (proof.source.len() + old_roots + suffix_roots) + 33 * merge_labels + extra);
        println!(concat!("{{\"kind\":\"extension\",\"old\":{},\"new\":{},\"wire_bytes\":{},",
            "\"source_hashes\":{},\"old_roots\":{},\"suffix_roots\":{},\"merge_labels\":{},",
            "\"wire_sha256\":\"{}\",\"round_trip_verified\":true}}"),
            old, new, bytes.len(), proof.source.len(), old_roots, suffix_roots, merge_labels, hex(&Sha256::digest(&bytes)));
        extensions += 1;
    } } }
    println!("{{\"kind\":\"complete\",\"queries\":{queries},\"extensions\":{extensions},\"suffix_checks\":{suffix_checks},\"passed\":true}}");
}
