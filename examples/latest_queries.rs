//! Latest and suffix-absence measurements for the hash dictionary, not the forest.
use ats::dictionary::{self, Auditor, Dictionary};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let seed: u64 = std::env::args().nth(1).expect("process seed").parse()?;
    let mut cases = vec![
        (1_u64, 1_u64),
        (64, 1),
        (64, 16),
        (64, 256),
        (64, 4096),
        (4096, 16),
    ];
    if seed % 2 != 0 {
        cases.reverse();
    }
    let mut fixtures = Vec::new();
    for (distinct_keys, versions) in cases {
        let n = distinct_keys + versions - 1;
        let mut d = Dictionary::new();
        let mut target_seen = 0;
        let mut next_other = 1_u64;
        let start = Instant::now();
        for i in 0..n {
            let key = if target_seen < versions && i == target_seen * n / versions {
                target_seen += 1;
                0
            } else {
                let k = next_other;
                next_other += 1;
                k
            };
            d.append(&key.to_be_bytes(), &(i ^ seed).to_be_bytes())?;
        }
        let append_ns = ns(start);
        assert_eq!(target_seen, versions);
        assert_eq!(next_other, distinct_keys);
        let start = Instant::now();
        let cp = d.checkpoint();
        let checkpoint_ns = ns(start);
        let key = 0_u64.to_be_bytes();
        let absent_key = u64::MAX.to_be_bytes();
        let latest = d.latest(&key);
        let full = d.lookup(&key);
        let absent = d.prove_suffix_absence(&absent_key, 0)?;
        assert_eq!(full.records.len() as u64, versions);
        assert_eq!(
            latest.latest.as_ref().map(|w| &w.record),
            full.records.last()
        );
        let suffix_start = latest.latest.as_ref().unwrap().record.index + 1;
        let suffix = d.prove_suffix_absence(&key, suffix_start)?;
        dictionary::verify_suffix_absence(&cp, &key, suffix_start, &suffix)?;
        assert!(dictionary::verify_suffix_absence(&cp, &key, suffix_start - 1, &suffix).is_err());
        let mut rounds = Vec::new();
        for round in 0_u64..20 {
            let mut latest_times = [0; 2];
            let mut full_times = [0; 2];
            for which in if (seed + round) % 2 == 0 {
                [0, 1]
            } else {
                [1, 0]
            } {
                if which == 0 {
                    let start = Instant::now();
                    let proof = black_box(d.latest(black_box(&key)));
                    latest_times[0] = ns(start);
                    let start = Instant::now();
                    dictionary::verify_latest(black_box(&cp), &key, black_box(&proof))?;
                    latest_times[1] = ns(start);
                    assert_eq!(
                        proof.latest.as_ref().map(|w| &w.record),
                        full.records.last()
                    );
                } else {
                    let start = Instant::now();
                    let proof = black_box(d.lookup(black_box(&key)));
                    full_times[0] = ns(start);
                    let start = Instant::now();
                    dictionary::verify_lookup(black_box(&cp), &key, black_box(&proof))?;
                    full_times[1] = ns(start);
                    assert_eq!(
                        proof.records.last(),
                        latest.latest.as_ref().map(|w| &w.record)
                    );
                }
            }
            let start = Instant::now();
            let absence = black_box(d.prove_suffix_absence(&absent_key, 0)?);
            let absence_prove_ns = ns(start);
            let start = Instant::now();
            dictionary::verify_suffix_absence(black_box(&cp), &absent_key, 0, black_box(&absence))?;
            let absence_verify_ns = ns(start);
            rounds.push(json!({"round":round,"latest_prove_ns":latest_times[0],"latest_verify_ns":latest_times[1],
                "history_prove_ns":full_times[0],"history_verify_ns":full_times[1],
                "absence_prove_ns":absence_prove_ns,"absence_verify_ns":absence_verify_ns}));
        }
        // Full correspondence audit is charged separately, never inferred from a latest link.
        let start = Instant::now();
        let audit = d.prove_audit(0, n)?;
        let audit_prove_ns = ns(start);
        let start = Instant::now();
        let mut auditor = Auditor::new();
        auditor.advance(cp, &audit)?;
        let audit_verify_ns = ns(start);
        auditor.verify_latest(&key, &latest)?;
        auditor.verify_suffix_absence(&key, suffix_start, &suffix)?;
        auditor.verify_suffix_absence(&absent_key, 0, &absent)?;
        fixtures.push(json!({"distinct_keys":distinct_keys,"versions":versions,"records":n,
            "append_total_ns":append_ns,"checkpoint_ns":checkpoint_ns,"rounds":rounds,
            "latest_json_bytes":serde_json::to_vec(&latest)?.len(),"history_json_bytes":serde_json::to_vec(&full)?.len(),
            "absence_json_bytes":serde_json::to_vec(&absent)?.len(),"map_siblings":latest.map.siblings.len(),
            "extra_predecessor_hash_payload_bytes":32*distinct_keys,
            "audit_records":audit.steps.len(),"audit_prove_ns":audit_prove_ns,"audit_verify_ns":audit_verify_ns,
            "audit_json_bytes":serde_json::to_vec(&audit)?.len(),"checkpoint":cp,
            "latest_proof":latest,"absence_proof":absent,"suffix_start":suffix_start}));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"seed":seed,"fixtures":fixtures,
        "all_checks_passed":true,"new_forest_backend":false,"sota_claim":false,
        "query_timing_excludes_checkpoint_and_audit":true,"historical_map_acceleration":false}))?
    );
    Ok(())
}
