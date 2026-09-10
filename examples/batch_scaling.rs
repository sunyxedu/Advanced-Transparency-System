//! Same-proof deterministic/randomized verification with a same-process hash log.
use ats::algebraic::{
    general_log::{ExperimentalLog, GeneralParameters},
    prefix::PrefixProof,
    setup::PublicPowers,
};
use rand::{
    SeedableRng,
    rngs::{OsRng, StdRng},
};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn measure(mut operation: impl FnMut() -> ats::Result<()>, repetitions: u128) -> ats::Result<u128> {
    let start = Instant::now();
    for _ in 0..repetitions {
        operation()?;
    }
    Ok(start.elapsed().as_nanos() / repetitions)
}

fn compare(
    direct: impl FnMut() -> ats::Result<()>,
    batched: impl FnMut() -> ats::Result<()>,
    round: u64,
) -> ats::Result<(u128, u128)> {
    if round % 2 == 0 {
        let a = measure(direct, 10)?;
        Ok((a, measure(batched, 10)?))
    } else {
        let b = measure(batched, 10)?;
        Ok((measure(direct, 10)?, b))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let n = 4_096u64;
    for round in 0..3 {
        let schedules = if round % 2 == 0 {
            ["shallow", "linear_cache"]
        } else {
            ["linear_cache", "shallow"]
        };
        for name in schedules {
            let widths: &[usize] = if name == "shallow" {
                &[2, 2, 4, 16, 32]
            } else {
                &[2, 2, 2, 2, 4, 8, 16]
            };
            let degree = *widths.iter().max().unwrap();
            let mut setup_rng = StdRng::seed_from_u64(1501 + round);
            let start = Instant::now();
            let a = PublicPowers::insecure_test_setup(degree, &mut setup_rng)?;
            let b = PublicPowers::insecure_test_setup(degree, &mut setup_rng)?;
            let generation_ns = start.elapsed().as_nanos();
            let start = Instant::now();
            let a = PublicPowers::from_points(a.g1_powers().to_vec(), a.g2_powers().to_vec())?;
            let b = PublicPowers::from_points(b.g1_powers().to_vec(), b.g2_powers().to_vec())?;
            let validation_ns = start.elapsed().as_nanos();
            let start = Instant::now();
            let p = GeneralParameters::from_shared_powers(widths, &a, &b)?;
            let derivation_ns = start.elapsed().as_nanos();
            let vk = p.verifier_key();
            let start = Instant::now();
            let mut log = ExperimentalLog::new(&p);
            let initialize_ns = start.elapsed().as_nanos();
            let start = Instant::now();
            for i in 0..n {
                log.append(black_box(&i.to_be_bytes()))?;
            }
            let append_with_root_ns = start.elapsed().as_nanos() as f64 / n as f64;
            println!(
                "{}",
                json!({"operation":"summary", "schedule":name, "round":round, "n":n,
                "widths":widths, "capacity":p.capacity(), "height":p.height(),
                "generation_ns":generation_ns, "validation_ns":validation_ns, "derivation_ns":derivation_ns,
                "initialize_ns":initialize_ns, "append_with_root_ns":append_with_root_ns,
                "historical_cache_g1_elements":log.retained_group_elements(),
                "shared_quotient_table_g1_elements":p.quotient_table_points(), "production_setup":false,"sota_claim":false})
            );
            // Verifier randomness is fresh OS entropy, independently of public setup seeds.
            let mut verifier_rng = OsRng;
            for (size, index) in [(n, 0), (n, n / 2), (n, n - 1), (n / 3, 0)] {
                let start = Instant::now();
                let cp = log.checkpoint_at(size)?;
                let checkpoint_ns = start.elapsed().as_nanos();
                let start = Instant::now();
                let proof = log.prove_inclusion(index, size)?;
                let prove_ns = start.elapsed().as_nanos();
                let value = index.to_be_bytes();
                let (direct_ns, batched_ns) = compare(
                    || vk.verify_inclusion(&cp, index, &value, black_box(&proof)),
                    || {
                        vk.verify_inclusion_batched(
                            &cp,
                            index,
                            &value,
                            black_box(&proof),
                            &mut verifier_rng,
                        )
                    },
                    round,
                )?;
                println!(
                    "{}",
                    json!({"operation":"inclusion", "schedule":name, "round":round,
                    "size":size, "index":index,"checkpoint_ns":checkpoint_ns,"prove_ns":prove_ns,
                    "direct_verify_ns":direct_ns,"batched_verify_ns":batched_ns,"proof_bytes":proof.logical_bytes(),
                    "direct_pairing_equations":p.height(),"batched_pairing_terms":2})
                );
            }
            let old = log.checkpoint_at(n / 3)?;
            let new = log.checkpoint();
            let start = Instant::now();
            let proof = log.prove_consistency(n / 3, n)?;
            let prove_ns = start.elapsed().as_nanos();
            let (direct_ns, batched_ns) = compare(
                || vk.verify_consistency(&old, &new, black_box(&proof)),
                || vk.verify_consistency_batched(&old, &new, black_box(&proof), &mut verifier_rng),
                round,
            )?;
            let proper = proof
                .steps
                .iter()
                .filter(|s| matches!(s.prefix, PrefixProof::Proper(_)))
                .count();
            let boundaries = proof.steps.iter().filter(|s| s.boundary.is_some()).count();
            println!(
                "{}",
                json!({"operation":"consistency","schedule":name,"round":round,
                "old_size":old.size,"new_size":new.size,"prove_ns":prove_ns,
                "direct_verify_ns":direct_ns,"batched_verify_ns":batched_ns,"proof_bytes":proof.logical_bytes(),
                "direct_pairing_equations":2*proper+2*boundaries,
                "batched_pairing_terms":proper+1+usize::from(proper>0)+usize::from(boundaries>0)})
            );
        }
        let mut log = ats::log::Log::new();
        let start = Instant::now();
        for i in 0..n {
            log.append(black_box(&i.to_be_bytes()))?;
            black_box(log.checkpoint());
        }
        let append_with_root_ns = start.elapsed().as_nanos() as f64 / n as f64;
        println!(
            "{}",
            json!({"operation":"hash_summary","round":round,"n":n,
            "append_with_root_ns":append_with_root_ns,"cached_hashes":log.stored_hashes()})
        );
        for (size, index) in [(n, 0), (n, n / 2), (n, n - 1), (n / 3, 0)] {
            let cp = log.checkpoint_at(size)?;
            let start = Instant::now();
            let proof = log.prove_inclusion(index, size)?;
            let prove_ns = start.elapsed().as_nanos();
            let verify_ns = measure(
                || ats::log::verify_inclusion(&cp, index, &index.to_be_bytes(), black_box(&proof)),
                200,
            )?;
            println!(
                "{}",
                json!({"operation":"hash_inclusion","round":round,"size":size,"index":index,
                "prove_ns":prove_ns,"verify_ns":verify_ns,"proof_bytes":32*proof.siblings.len()})
            );
        }
        let old = log.checkpoint_at(n / 3)?;
        let new = log.checkpoint();
        let start = Instant::now();
        let proof = log.prove_consistency(n / 3, n)?;
        let prove_ns = start.elapsed().as_nanos();
        let verify_ns = measure(
            || ats::log::verify_consistency(&old, &new, black_box(&proof)),
            200,
        )?;
        println!(
            "{}",
            json!({"operation":"hash_consistency","round":round,"old_size":old.size,"new_size":new.size,
            "prove_ns":prove_ns,"verify_ns":verify_ns,"proof_bytes":32*(proof.old_frontier.len()+proof.suffix.len())})
        );
    }
    Ok(())
}
