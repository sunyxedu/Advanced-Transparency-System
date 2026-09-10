//! Compare two cache schedules at equal capacity, including historical queries.
use ats::algebraic::general_log::{ExperimentalLog, GeneralParameters};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for repeat in 0..3 {
        // Alternate order to avoid assigning every first measurement to one scheme.
        let schedules = if repeat % 2 == 0 {
            ["shallow", "linear_cache"]
        } else {
            ["linear_cache", "shallow"]
        };
        for name in schedules {
            let widths: &[usize] = match name {
                "shallow" => &[2, 2, 4, 16, 32],
                _ => &[2, 2, 2, 2, 4, 8, 16],
            };
            let started = Instant::now();
            let p = GeneralParameters::insecure_test_setup_with_widths(
                widths,
                &mut StdRng::seed_from_u64(910 + repeat),
            )?;
            let setup_ns = started.elapsed().as_nanos();
            let vk = p.verifier_key();
            let started = Instant::now();
            let mut log = ExperimentalLog::new(&p);
            let initialize_ns = started.elapsed().as_nanos();
            let n = 4_096u64;
            let started = Instant::now();
            for i in 0..n {
                log.append(black_box(&i.to_be_bytes()))?;
            }
            let append_with_root_ns = started.elapsed().as_nanos() as f64 / n as f64;
            println!(
                "{}",
                json!({"operation":"summary", "schedule":name, "repeat":repeat,
                    "widths":widths, "n":n, "capacity":p.capacity(), "height":p.height(),
                    "setup_ns":setup_ns, "initialize_ns":initialize_ns,
                    "append_with_root_ns":append_with_root_ns,
                    "historical_cache_g1_elements":log.retained_group_elements(),
                    "shared_quotient_table_g1_elements":p.quotient_table_points(),
                    "production_setup":false, "sota_claim":false})
            );
            for (size, index) in [(n, 0), (n, n / 2), (n, n - 1), (n / 3, 0)] {
                let started = Instant::now();
                let cp = log.checkpoint_at(size)?;
                let checkpoint_ns = started.elapsed().as_nanos();
                let started = Instant::now();
                let proof = log.prove_inclusion(index, size)?;
                let prove_ns = started.elapsed().as_nanos();
                let started = Instant::now();
                for _ in 0..10 {
                    vk.verify_inclusion(&cp, index, &index.to_be_bytes(), black_box(&proof))?;
                }
                println!(
                    "{}",
                    json!({"operation":"inclusion", "schedule":name, "repeat":repeat,
                        "size":size, "index":index, "checkpoint_ns":checkpoint_ns,
                        "prove_ns":prove_ns, "verify_ns":started.elapsed().as_nanos()/10,
                        "proof_bytes":proof.logical_bytes()})
                );
            }
            let old = log.checkpoint_at(n / 3)?;
            let cp = log.checkpoint();
            let started = Instant::now();
            let proof = log.prove_consistency(n / 3, n)?;
            let prove_ns = started.elapsed().as_nanos();
            let started = Instant::now();
            for _ in 0..10 {
                vk.verify_consistency(&old, &cp, black_box(&proof))?;
            }
            println!(
                "{}",
                json!({"operation":"consistency", "schedule":name, "repeat":repeat,
                    "old_size":old.size, "new_size":n, "prove_ns":prove_ns,
                    "verify_ns":started.elapsed().as_nanos()/10,
                    "proof_bytes":proof.logical_bytes()})
            );
        }
        let n = 4_096u64;
        let mut baseline = ats::log::Log::new();
        let started = Instant::now();
        for i in 0..n {
            baseline.append(black_box(&i.to_be_bytes()))?;
            black_box(baseline.checkpoint());
        }
        let append_with_root_ns = started.elapsed().as_nanos() as f64 / n as f64;
        let cp = baseline.checkpoint();
        let proof = baseline.prove_inclusion(0, n)?;
        let started = Instant::now();
        for _ in 0..200 {
            ats::log::verify_inclusion(&cp, 0, &0u64.to_be_bytes(), black_box(&proof))?;
        }
        println!(
            "{}",
            json!({"operation":"hash_baseline", "repeat":repeat, "n":n,
                "append_with_root_ns":append_with_root_ns, "cached_hashes":baseline.stored_hashes(),
                "inclusion_hash_bytes":proof.siblings.len()*32,
                "verify_ns":started.elapsed().as_nanos()/200})
        );
    }
    Ok(())
}
