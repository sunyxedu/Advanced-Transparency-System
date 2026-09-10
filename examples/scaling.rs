//! Reproducible local costs; no measurements of third-party implementations.
use ats::{
    dictionary::{self, Dictionary},
    log::{self, Log},
};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for n in [1_023u64, 1_024, 1_025, 16_384, 65_535, 65_536] {
        let mut log = Log::new();
        let start = Instant::now();
        for i in 0..n {
            log.append(black_box(&i.to_be_bytes()))?;
        }
        let append_ns = start.elapsed().as_nanos() as f64 / n as f64;
        let start = Instant::now();
        let cp = log.checkpoint();
        let root_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let proof = log.prove_inclusion(n / 3, n)?;
        let prove_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        for _ in 0..200 {
            log::verify_inclusion(
                black_box(&cp),
                n / 3,
                &(n / 3).to_be_bytes(),
                black_box(&proof),
            )?;
        }
        let verify_ns = start.elapsed().as_nanos() / 200;
        let old = log.checkpoint_at(n / 3)?;
        let extension = log.prove_consistency(n / 3, n)?;
        log::verify_consistency(&old, &cp, &extension)?;
        let b = (n as f64).sqrt().ceil() as u64;
        println!(
            "{}",
            json!({"backend":"log","n":n,"append_ns":append_ns,"checkpoint_ns":root_ns,"prove_ns":prove_ns,"verify_ns":verify_ns,"inclusion_hash_bytes":32*proof.siblings.len(),"consistency_hash_bytes":32*(extension.old_frontier.len()+extension.suffix.len()),"stored_hashes":log.stored_hashes(),"ats_fixed_chunk_membership_hash_bound_model_only":b+n.div_ceil(b)-2})
        );
    }
    for n in [256u64, 1_024, 4_096] {
        let mut dictionary = Dictionary::new();
        let start = Instant::now();
        for i in 0..n {
            dictionary.append(&(i % (n / 4)).to_be_bytes(), &i.to_be_bytes())?;
        }
        let append_ns = start.elapsed().as_nanos() as f64 / n as f64;
        let cp = dictionary.checkpoint();
        let key = 0u64.to_be_bytes();
        let start = Instant::now();
        let proof = dictionary.lookup(&key);
        let prove_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        for _ in 0..20 {
            dictionary::verify_lookup(black_box(&cp), &key, black_box(&proof))?;
        }
        let verify_ns = start.elapsed().as_nanos() / 20;
        let old = dictionary.prefix(n - 16)?.checkpoint();
        let start = Instant::now();
        let audit = dictionary.prove_audit(n - 16, n)?;
        let audit_prove_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        dictionary::verify_audit(&old, &cp, &audit)?;
        let audit_verify_ns = start.elapsed().as_nanos();
        println!(
            "{}",
            json!({"backend":"dictionary","n":n,"keys":n/4,"history_len":proof.records.len(),"append_ns":append_ns,"prove_ns":prove_ns,"verify_ns":verify_ns,"map_siblings":proof.map.siblings.len(),"lookup_json_bytes":serde_json::to_vec(&proof)?.len(),"audit_delta":16,"audit_prove_ns":audit_prove_ns,"audit_verify_ns":audit_verify_ns,"audit_json_bytes":serde_json::to_vec(&audit)?.len()})
        );
    }
    Ok(())
}
