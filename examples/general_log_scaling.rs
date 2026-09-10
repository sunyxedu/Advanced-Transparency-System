//! Single-run general-log candidate measurements, with arbitrary old positions.
use ats::algebraic::general_log::{ExperimentalLog, GeneralParameters};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for (height, n) in [(3, 16u64), (4, 256), (5, 1_024), (5, 4_096)] {
        let started = Instant::now();
        // Public seeds intentionally reproduce insecure experimental parameters.
        let parameters =
            GeneralParameters::insecure_test_setup(height, &mut StdRng::seed_from_u64(901))?;
        let setup_ns = started.elapsed().as_nanos();
        let vk = parameters.verifier_key();
        let started = Instant::now();
        let mut log = ExperimentalLog::new(&parameters);
        let initialize_ns = started.elapsed().as_nanos();
        let started = Instant::now();
        for i in 0..n {
            log.append(black_box(&i.to_be_bytes()))?;
        }
        let append_ns = started.elapsed().as_nanos() as f64 / n as f64;
        let checkpoint = log.checkpoint();
        for (size, index) in [(n, 0), (n, n / 2), (n, n - 1), (n / 3, 0)] {
            let cp = log.checkpoint_at(size)?;
            let started = Instant::now();
            let proof = log.prove_inclusion(index, size)?;
            let prove_ns = started.elapsed().as_nanos();
            let started = Instant::now();
            for _ in 0..10 {
                vk.verify_inclusion(
                    black_box(&cp),
                    index,
                    &index.to_be_bytes(),
                    black_box(&proof),
                )?;
            }
            let verify_ns = started.elapsed().as_nanos() / 10;
            println!(
                "{}",
                json!({"operation":"inclusion","height":height,"capacity":parameters.capacity(),"n":n,"size":size,"index":index,"proof_bytes":proof.logical_bytes(),"prove_ns":prove_ns,"verify_ns":verify_ns})
            );
        }
        let old = log.checkpoint_at(n / 3)?;
        let started = Instant::now();
        let proof = log.prove_consistency(n / 3, n)?;
        let consistency_prove_ns = started.elapsed().as_nanos();
        let started = Instant::now();
        for _ in 0..10 {
            vk.verify_consistency(black_box(&old), black_box(&checkpoint), black_box(&proof))?;
        }
        let consistency_verify_ns = started.elapsed().as_nanos() / 10;
        println!(
            "{}",
            json!({"operation":"summary","height":height,"capacity":parameters.capacity(),"n":n,"setup_ns":setup_ns,"initialize_ns":initialize_ns,"append_with_root_ns":append_ns,"historical_cache_g1_elements":log.retained_group_elements(),"shared_quotient_table_g1_elements":parameters.quotient_table_points(),"consistency_bytes":proof.logical_bytes(),"consistency_prove_ns":consistency_prove_ns,"consistency_verify_ns":consistency_verify_ns,"production_setup":false,"sota_claim":false})
        );
        let mut baseline = ats::log::Log::new();
        let started = Instant::now();
        for i in 0..n {
            baseline.append(black_box(&i.to_be_bytes()))?;
            black_box(baseline.checkpoint());
        }
        let baseline_append_ns = started.elapsed().as_nanos() as f64 / n as f64;
        let cp = baseline.checkpoint();
        let proof = baseline.prove_inclusion(0, n)?;
        let started = Instant::now();
        for _ in 0..200 {
            ats::log::verify_inclusion(black_box(&cp), 0, &0u64.to_be_bytes(), black_box(&proof))?;
        }
        println!(
            "{}",
            json!({"operation":"hash_baseline","n":n,"append_with_root_ns":baseline_append_ns,"inclusion_hash_bytes":proof.siblings.len()*32,"verify_ns":started.elapsed().as_nanos()/200,"cached_hashes":baseline.stored_hashes()})
        );
    }
    Ok(())
}
