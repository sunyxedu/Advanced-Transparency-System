//! Instrumented matched components, certified original endpoints and full wire
//! proofs. No allocator instrumentation, cold-cache or deployment claim.
use ats_counter_certificates_research::*;
use ml_dsa::Keypair;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt::{self, Write}, hint::black_box, time::Instant};
#[allow(dead_code)]
#[path = "support/raw_query_fixture.rs"] mod fixture;
#[path = "support/capped_raw_query_shape.rs"] mod shape;
use fixture::{Mapper, raw, labels};
use shape::{Shape, Work};

const REPEATS: usize = 3;
fn timed<T>(f: impl FnOnce() -> T) -> (T, u128) {
    let start = Instant::now(); let result = black_box(f()); (result, start.elapsed().as_nanos())
}
fn hex(value: &[u8]) -> String {
    let mut out = String::new(); for b in value { write!(out, "{b:02x}").unwrap(); } out
}
fn args() -> (&'static str, RawIndexProfile, &'static str, usize) {
    let mut args = std::env::args().skip(1);
    let (backend, profile) = match args.next().as_deref() {
        Some("persistent") => ("persistent", RawIndexProfile::Persistent),
        Some("capped") => ("capped", RawIndexProfile::CappedChain { failure_bits: 128 }), _ => panic!("backend"),
    };
    let pattern = match args.next().as_deref() {
        Some("fresh") => "fresh", Some("hot") => "hot", Some("mixed4096") => "mixed4096", Some("fanout") => "fanout", _ => panic!("pattern"),
    };
    let count = args.next().unwrap().parse().unwrap(); assert!(args.next().is_none()); (backend, profile, pattern, count)
}
fn seed(interval: Interval, attempt: usize) -> Option<Hash> {
    let mut h = Sha256::new(); h.update(b"ats-set-chain-raw/capacity-seed-fixture/v1\0");
    h.update((interval.start as u64).to_be_bytes()); h.update(interval.height.to_be_bytes()); h.update((attempt as u64).to_be_bytes());
    Some(h.finalize().into())
}
struct Stats<'a>(&'a [u128]);
impl fmt::Display for Stats<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut values = self.0.to_vec(); values.sort_unstable(); let n = values.len();
        let quantile = |p: usize| if n == 0 { 0 } else { values[(n * p).div_ceil(100).saturating_sub(1)] };
        write!(f, "{{\"samples\":{n},\"sum_ns\":{},\"min_ns\":{},\"median_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"max_ns\":{}}}",
            values.iter().sum::<u128>(), values.first().copied().unwrap_or(0), quantile(50), quantile(95), quantile(99), values.last().copied().unwrap_or(0))
    }
}
enum Transcript { Persistent(Vec<RawEventTranscript>), Capped(Vec<CappedScheduledAppend>) }
enum Session { Persistent(RawStreamingSigningSession<Mapper>), Capped(RawStreamingCappedSigningSession<Mapper>) }
impl Session {
    fn new(policy: &RawReplayPolicy, key: ReplaySigningKey) -> Self {
        match policy.context().profile {
            RawIndexProfile::Persistent => Self::Persistent(RawStreamingSigningSession::new(policy, key, Mapper).unwrap()),
            RawIndexProfile::CappedChain { .. } => Self::Capped(RawStreamingCappedSigningSession::new(policy, key, Mapper).unwrap()), _ => unreachable!(),
        }
    }
    fn advance(&mut self, input: &[u8], transcript: &Transcript, cp: RawLogCheckpoint) -> (RawLogCheckpoint, usize, usize) {
        match (self, transcript) {
            (Self::Persistent(s), Transcript::Persistent(ts)) => {
                let cp = s.advance(input, ts, cp).unwrap(); let w = s.last_advance_work().unwrap(); (cp, w.index.hashes(), 0)
            }
            (Self::Capped(s), Transcript::Capped(ts)) => {
                let cp = s.advance(input, ts, cp).unwrap(); let w = s.last_advance_work().unwrap();
                assert!(w.index.capped.service_steps as u128 <= w.index.capped.service_bound); (cp, w.index.index_hashes, w.index.capped.service_steps)
            }
            _ => unreachable!(),
        }
    }
    fn attest(&self, policy: &RawReplayPolicy, cp: RawLogCheckpoint, source: &[u8]) -> ReplayAttestation {
        match self { Self::Persistent(s) => s.attest(policy, cp, source).unwrap(), Self::Capped(s) => s.attest(policy, cp, source).unwrap() }
    }
}
struct Saved { trusted: CertifiedRawLog, wire: Vec<u8> }
fn certify(policy: &RawReplayPolicy, key: &ReplaySigningKey, sessions: &[Session], cp: RawLogCheckpoint) -> Saved {
    let (source_signature, source_ns) = timed(|| sign_raw_source(key, cp.context, cp.source()).unwrap());
    let mut attestations = Vec::new(); let mut attest_ns = Vec::new();
    for s in sessions { let (vote, ns) = timed(|| s.attest(policy, cp, &source_signature)); attestations.push(vote); attest_ns.push(ns); }
    attestations.sort_unstable_by_key(|v| v.signer);
    let message = RawWireMessage::Certificate(RawReplayCertificate { policy_id: policy.id(), checkpoint: cp, source_signature, attestations });
    let mut encode_ns = Vec::new(); let mut decode_ns = Vec::new(); let mut verify_ns = Vec::new(); let mut saved = None;
    for _ in 0..REPEATS {
        let (bytes, ns) = timed(|| encode_raw_message(&message).unwrap()); encode_ns.push(ns);
        let (decoded, ns) = timed(|| decode_raw_message(&bytes).unwrap()); decode_ns.push(ns); assert_eq!(decoded, message);
        let RawWireMessage::Certificate(cert) = &decoded else { unreachable!() };
        let ((trusted, work), ns) = timed(|| policy.authenticate(cert).unwrap()); verify_ns.push(ns);
        assert_eq!(trusted.checkpoint(), cp); assert_eq!((work.source_signature_checks, work.replay_signature_checks, work.signature_bytes), (1, 3, 4 * 2420));
        if let Some(Saved { wire, trusted: previous }) = &saved { assert_eq!(*wire, bytes); assert_eq!(*previous, trusted); }
        else { saved = Some(Saved { trusted, wire: bytes }); }
    }
    let saved = saved.unwrap(); let expected = if matches!(cp.context.profile, RawIndexProfile::Persistent) { 10034 } else { 10036 };
    assert_eq!(saved.wire.len(), expected);
    println!(concat!("{{\"kind\":\"certificate\",\"prefix\":{},\"events\":{},\"source_root\":\"{}\",\"index_root\":\"{}\",",
        "\"wire_bytes\":{},\"wire_sha256\":\"{}\",\"source_sign_ns\":{},\"attest_ns\":{:?},",
        "\"encode_ns\":{:?},\"decode_ns\":{:?},\"authenticate_ns\":{:?},\"signature_checks\":4}}"),
        cp.source_count, cp.index.count, hex(&cp.source_root), hex(&cp.index.root), saved.wire.len(), hex(&Sha256::digest(&saved.wire)),
        source_ns, attest_ns, encode_ns, decode_ns, verify_ns);
    saved
}
fn expected(prefix: usize, pattern: &str, label: u64) -> Vec<usize> {
    (0..prefix).filter(|&i| { let (keys, n) = labels(i, pattern); keys[..n].contains(&label) }).collect()
}
fn check_records<'a>(records: impl Iterator<Item = &'a RawRecordResult>, expected: &[usize], pattern: &str) -> String {
    let mut h = Sha256::new(); h.update(b"ats-raw-query/answer-fixture/v1\0"); h.update((expected.len() as u64).to_be_bytes()); let mut count = 0;
    for r in records {
        assert_eq!(Some(&r.position), expected.get(count)); assert_eq!(r.leaf_input, raw(r.position, pattern));
        h.update((r.position as u64).to_be_bytes()); h.update((r.leaf_input.len() as u64).to_be_bytes()); h.update(&r.leaf_input); count += 1;
    } assert_eq!(count, expected.len()); hex(&h.finalize())
}
fn query(archive: &RawLogArchive<Mapper>, saved: &Saved, pattern: &str, label: u64, history: bool) -> usize {
    let prefix = saved.trusted.checkpoint().source_count; let key = label.to_be_bytes(); let positions = expected(prefix, pattern, label);
    let mut generate_ns = Vec::new(); let mut encode_ns = Vec::new(); let mut decode_ns = Vec::new(); let mut verify_ns = Vec::new();
    let mut suffix_ns = Vec::new(); let mut thresholds = Vec::new(); let mut accepted = 0; let mut reference = None;
    for repetition in 0..REPEATS {
        let ((message, work), ns) = timed(|| if history {
            let (p, w) = archive.prove_history(prefix, &key).unwrap(); (RawWireMessage::History(p), w)
        } else { let (p, w) = archive.prove_latest(prefix, &key).unwrap(); (RawWireMessage::Latest(p), w) }); generate_ns.push(ns);
        let (bytes, ns) = timed(|| encode_raw_message(&message).unwrap()); encode_ns.push(ns);
        let (decoded, ns) = timed(|| decode_raw_message(&bytes).unwrap()); decode_ns.push(ns);
        assert_eq!(decoded, message); assert_eq!(encode_raw_message(&decoded).unwrap(), bytes);
        let shape = Shape::inspect(&decoded); assert_eq!(shape.bytes, bytes.len()); shape.check_work(work, history);
        let answer = match &decoded {
            RawWireMessage::History(p) => {
                let (records, ns) = timed(|| saved.trusted.verify_history(&key, p).unwrap()); verify_ns.push(ns);
                check_records(records.iter(), &positions, pattern)
            }
            RawWireMessage::Latest(p) => {
                let (record, ns) = timed(|| saved.trusted.verify_latest(&key, p).unwrap()); verify_ns.push(ns);
                let last: Vec<_> = positions.last().copied().into_iter().collect();
                let digest = check_records(record.into_iter(), &last, pattern);
                if repetition == 0 {
                    thresholds.extend([0, prefix / 2, prefix]); if let Some(&last) = positions.last() { thresholds.extend([last, last + 1]); }
                    thresholds.sort_unstable(); thresholds.dedup();
                    for &start in &thresholds {
                        let (valid, ns) = timed(|| saved.trusted.verify_suffix_absence(&key, start, p)); suffix_ns.push(ns);
                        let expected = positions.last().is_none_or(|&last| last < start); assert_eq!(valid, expected); accepted += usize::from(valid);
                    }
                    assert!(!saved.trusted.verify_suffix_absence(&key, prefix + 1, p));
                } digest
            }
            _ => unreachable!(),
        };
        let digest = hex(&Sha256::digest(&bytes));
        if let Some((_, _, old_answer, old_digest)) = &reference { assert_eq!(*old_answer, answer); assert_eq!(*old_digest, digest); }
        else { reference = Some((shape, work, answer, digest)); }
    }
    let (shape, work, answer, digest) = reference.unwrap(); let mode = if history { "history" } else { "latest" };
    println!(concat!("{{\"kind\":\"query\",\"mode\":\"{}\",\"prefix\":{},\"label\":{},\"answer_sha256\":\"{}\",",
        "\"wire_sha256\":\"{}\",\"shape\":{},\"work\":{},\"generate_ns\":{:?},\"encode_ns\":{:?},",
        "\"decode_ns\":{:?},\"verify_cached_ns\":{:?},\"suffix_thresholds\":{:?},\"accepted_suffixes\":{},",
        "\"suffix_verify_cached_ns\":{:?},\"certificate_wire_bytes\":{},\"round_trip_verified\":true}}"),
        mode, prefix, label, answer, digest, shape, Work(work), generate_ns, encode_ns, decode_ns, verify_ns, thresholds, accepted, suffix_ns, saved.wire.len());
    thresholds.len()
}
fn extension(archive: &RawLogArchive<Mapper>, old: &Saved, new: &Saved) {
    let (a, b) = (old.trusted.checkpoint().source_count, new.trusted.checkpoint().source_count);
    let mut generate_ns = Vec::new(); let mut encode_ns = Vec::new(); let mut decode_ns = Vec::new(); let mut verify_ns = Vec::new(); let mut reference = None;
    for _ in 0..REPEATS {
        let (message, ns) = timed(|| RawWireMessage::Extension(archive.prove_extension(a, b).unwrap())); generate_ns.push(ns);
        let (bytes, ns) = timed(|| encode_raw_message(&message).unwrap()); encode_ns.push(ns);
        let (decoded, ns) = timed(|| decode_raw_message(&bytes).unwrap()); decode_ns.push(ns); assert_eq!(decoded, message);
        let RawWireMessage::Extension(p) = decoded else { unreachable!() };
        let (valid, ns) = timed(|| old.trusted.verify_extension(&new.trusted, &p)); verify_ns.push(ns); assert!(valid);
        let (roots, suffix, merge, plain, full, extra) = match &p.index {
            RawIndexExtensionProof::Persistent(p) => (p.old_roots.len(), p.suffix_roots.len(), 0, 0, 0, 80),
            RawIndexExtensionProof::CappedChain(p) => {
                let full = p.chronology.merge_branches.iter().filter(|b| matches!(b, CappedBranch::FullSet(_))).count();
                let merge = p.chronology.merge_branches.len();
                (p.chronology.old_roots.len(), p.chronology.suffix_roots.len(), merge, merge - full, full, 248)
            }, _ => unreachable!(),
        };
        assert_eq!(bytes.len(), 18 + extra + 32 * (p.source.len() + roots + suffix) + plain + 73 * full);
        let value = (bytes.len(), hex(&Sha256::digest(&bytes)), p.source.len(), roots, suffix, merge, plain, full);
        if let Some(old) = &reference { assert_eq!(*old, value); } else { reference = Some(value); }
    }
    let (bytes, digest, source, roots, suffix, merge, plain, full) = reference.unwrap();
    println!(concat!("{{\"kind\":\"extension\",\"old\":{},\"new\":{},\"wire_bytes\":{},\"wire_sha256\":\"{}\",",
        "\"source_hashes\":{},\"old_roots\":{},\"suffix_roots\":{},\"merge_labels\":{},\"plain_merges\":{},\"full_merges\":{},\"generate_ns\":{:?},",
        "\"encode_ns\":{:?},\"decode_ns\":{:?},\"verify_cached_ns\":{:?},\"uncached_certificate_wire_bytes\":{},\"round_trip_verified\":true}}"),
        a, b, bytes, digest, source, roots, suffix, merge, plain, full, generate_ns, encode_ns, decode_ns, verify_ns,
        old.wire.len() + if a == b { 0 } else { new.wire.len() });
}

fn main() {
    let (backend, profile, pattern, count) = args(); assert_eq!(usize::BITS, 64);
    let overhead: Vec<_> = (0..1000).map(|_| timed(|| black_box(1usize)).1).collect();
    let ctx = RawLogContext { source_id: [43; 32], source_format: [44; 32], mapper_id: Mapper.id(), profile };
    let ((keys, policy, mut sessions, mut archive), setup_ns) = timed(|| {
        let keys: Vec<_> = (41u8..46).map(|i| ReplaySigningKey::from_seed(&[i; 32].into())).collect();
        let public = |k: &ReplaySigningKey| ReplayPublicKey::from_verifying_key(&k.verifying_key());
        let policy = RawReplayPolicy::new(ctx, public(&keys[0]), keys[1..].iter().map(public).collect(), 1, 3).unwrap();
        let sessions: Vec<_> = keys[1..4].iter().map(|k| Session::new(&policy, k.clone())).collect();
        (keys, policy, sessions, RawLogArchive::new(ctx, Mapper).unwrap())
    });
    let prefixes = BTreeSet::from([0, count.min(1), count / 4, count / 2, count.saturating_sub(1), count]);
    println!(concat!("{{\"kind\":\"setup\",\"backend\":\"{}\",\"pattern\":\"{}\",\"raw_records\":{},\"prefixes\":{:?},",
        "\"repeats\":{},\"auditors\":3,\"public_key_bytes\":{},\"setup_ns\":{},\"timer_overhead\":{},\"timer_samples_ns\":{:?}}}"),
        backend, pattern, count, prefixes.iter().copied().collect::<Vec<_>>(), REPEATS, 5 * REPLAY_PUBLIC_KEY_BYTES, setup_ns, Stats(&overhead), overhead);
    let mut saved = Vec::new();
    let mut produce_ns = Vec::with_capacity(count); let mut transcript_ns = Vec::with_capacity(count); let mut transcript_drop_ns = Vec::with_capacity(count);
    let mut audit_ns: [Vec<u128>; 3] = std::array::from_fn(|_| Vec::with_capacity(count));
    let mut producer_hashes = 0; let mut producer_steps = 0; let mut audit_hashes = [0; 3]; let mut audit_steps = [0; 3]; let mut seed_requests = 0;
    for prefix in 0..=count {
        if prefix != 0 {
            let input = raw(prefix - 1, pattern);
            let ((w, cp), ns) = timed(|| {
                let w = match profile {
                    RawIndexProfile::Persistent => archive.append(&input, |_| panic!("unexpected baseline seed")).unwrap(),
                    RawIndexProfile::CappedChain { .. } => archive.append_capped(&input, |i, a| { seed_requests += 1; seed(i, a) }).unwrap(), _ => unreachable!(),
                }; (w, archive.checkpoint(prefix).unwrap())
            }); produce_ns.push(ns); producer_hashes += w.index_hashes; producer_steps += w.capped.service_steps;
            let (transcript, ns) = timed(|| match profile {
                RawIndexProfile::Persistent => Transcript::Persistent(archive.transcript(prefix).unwrap().0),
                RawIndexProfile::CappedChain { .. } => Transcript::Capped(archive.capped_transcript(prefix).unwrap().0), _ => unreachable!(),
            }); transcript_ns.push(ns);
            for (i, session) in sessions.iter_mut().enumerate() {
                let ((accepted, hashes, steps), ns) = timed(|| session.advance(&input, &transcript, cp)); audit_ns[i].push(ns);
                assert_eq!(accepted, cp); audit_hashes[i] += hashes; audit_steps[i] += steps;
            }
            transcript_drop_ns.push(timed(|| drop(transcript)).1);
        }
        if prefixes.contains(&prefix) { saved.push(certify(&policy, &keys[0], &sessions, archive.checkpoint(prefix).unwrap())); }
    }
    assert_eq!(audit_hashes, [audit_hashes[0]; 3]); assert_eq!(audit_steps, [audit_steps[0]; 3]);
    println!(concat!("{{\"kind\":\"construction\",\"mapped_events\":{},\"producer_index_hashes\":{},\"producer_interval_steps\":{},",
        "\"audit_index_hashes\":{:?},\"audit_interval_steps\":{:?},\"seed_requests\":{},\"produce\":{},\"transcript\":{},",
        "\"transcript_drop\":{},\"audit\":[{},{},{}],\"retained_certificate_wire_bytes\":{}}}"),
        archive.event_len(), producer_hashes, producer_steps, audit_hashes, audit_steps, seed_requests, Stats(&produce_ns), Stats(&transcript_ns),
        Stats(&transcript_drop_ns), Stats(&audit_ns[0]), Stats(&audit_ns[1]), Stats(&audit_ns[2]), saved.iter().map(|s| s.wire.len()).sum::<usize>());
    println!("{{\"kind\":\"construction_samples\",\"produce_ns\":{produce_ns:?},\"transcript_ns\":{transcript_ns:?},\"transcript_drop_ns\":{transcript_drop_ns:?},\"audit_ns\":{audit_ns:?}}}");
    let mut queries = 0; let mut suffixes = 0; let mut sources = 0; let mut extensions = 0;
    for s in &saved {
        let prefix = s.trusted.checkpoint().source_count;
        for label in BTreeSet::from([0, 17, 4095, prefix.saturating_sub(1) as u64, count.saturating_sub(1) as u64, u64::MAX]) {
            for history in [true, false] { suffixes += query(&archive, s, pattern, label, history); queries += 1; }
        }
        if prefix > 0 { for position in BTreeSet::from([0, prefix / 2, prefix - 1]) {
            let input = raw(position, pattern); let mut generate_ns = Vec::new(); let mut verify_ns = Vec::new(); let mut hashes = None;
            for _ in 0..REPEATS {
                let (proof, ns) = timed(|| archive.prove_source(prefix, position).unwrap()); generate_ns.push(ns);
                let (valid, ns) = timed(|| s.trusted.verify_source(position, &input, &proof.hashes)); verify_ns.push(ns); assert!(valid);
                if let Some(previous) = hashes { assert_eq!(previous, proof.hashes.len()); } else { hashes = Some(proof.hashes.len()); }
            }
            let hashes = hashes.unwrap();
            println!("{{\"kind\":\"source\",\"prefix\":{prefix},\"position\":{position},\"sibling_hashes\":{hashes},\"hash_payload_bytes\":{},\"raw_bytes\":{},\"generate_ns\":{generate_ns:?},\"verify_cached_ns\":{verify_ns:?}}}", 32 * hashes, input.len()); sources += 1;
        } }
    }
    for (i, old) in saved.iter().enumerate() { for new in &saved[i..] { extension(&archive, old, new); extensions += 1; } }
    println!("{{\"kind\":\"complete\",\"queries\":{queries},\"suffix_checks\":{suffixes},\"sources\":{sources},\"extensions\":{extensions},\"certificates\":{},\"passed\":true}}", saved.len());
}
