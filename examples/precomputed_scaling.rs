//! Optional public precomputation, with matched historical queries and setup costs.
#[path = "support/belt.rs"]
mod belt;

use ats::{
    algebraic::{
        forest::{Checkpoint, ForestLog, ForestVerifier},
        general_log::GeneralParameters,
        setup::PublicPowers,
    },
    log,
};
use rand::{
    SeedableRng,
    rngs::{OsRng, StdRng},
};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn measure(mut f: impl FnMut() -> ats::Result<()>, repetitions: u128) -> ats::Result<u128> {
    let start = Instant::now();
    for _ in 0..repetitions {
        f()?;
    }
    Ok(start.elapsed().as_nanos() / repetitions)
}

fn pair(
    round: u64,
    direct: impl FnMut() -> ats::Result<()>,
    batched: impl FnMut() -> ats::Result<()>,
) -> ats::Result<(u128, u128)> {
    if round % 2 == 0 {
        Ok((measure(direct, 10)?, measure(batched, 10)?))
    } else {
        let b = measure(batched, 10)?;
        Ok((measure(direct, 10)?, b))
    }
}

fn candidate(
    p: &GeneralParameters,
    mode: &str,
    schedule: &str,
    round: u64,
) -> ats::Result<[Checkpoint; 2]> {
    let n = 4096u64;
    let start = Instant::now();
    let mut tree = ForestLog::new(p);
    let initialize_ns = start.elapsed().as_nanos();
    let vk = ForestVerifier::new(p);
    let start = Instant::now();
    for index in 0..n {
        tree.append(black_box(&index.to_be_bytes()))?;
        black_box(tree.checkpoint());
    }
    let append_with_root_ns = start.elapsed().as_nanos() as f64 / n as f64;
    println!(
        "{}",
        json!({"operation":"summary", "scheme":"forest", "mode":mode,
        "schedule":schedule,"round":round,"n":n,"capacity":p.capacity(),"height":p.height(),
        "initialize_ns":initialize_ns,"append_with_root_ns":append_with_root_ns,
        "historical_cache_g1_elements":tree.retained_group_elements(),
        "shared_quotient_table_g1_elements":p.quotient_table_points(),
        "shared_opening_update_table_g1_elements":p.opening_update_table_points(),
        "allocated_nodes":tree.allocated_nodes(),"freeze_events":tree.freeze_events(),
        "production_setup":false,"sota_claim":false})
    );
    for (size, index) in [(n, 0), (n, n / 2), (n, n - 1), (n / 3, 0)] {
        let start = Instant::now();
        let cp = tree.checkpoint_at(size)?;
        let checkpoint_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let proof = tree.prove_inclusion(index, size)?;
        let prove_ns = start.elapsed().as_nanos();
        let (direct, batched) = pair(
            round,
            || {
                vk.verify_inclusion(
                    black_box(&cp),
                    index,
                    &index.to_be_bytes(),
                    black_box(&proof),
                )
            },
            || {
                vk.verify_inclusion_batched(
                    black_box(&cp),
                    index,
                    &index.to_be_bytes(),
                    black_box(&proof),
                    &mut OsRng,
                )
            },
        )?;
        println!(
            "{}",
            json!({"operation":"inclusion","scheme":"forest","mode":mode,
            "schedule":schedule,"round":round,"size":size,"index":index,
            "checkpoint_ns":checkpoint_ns,"prove_ns":prove_ns,
            "direct_verify_ns":direct,"batched_verify_ns":batched,"proof_bytes":proof.logical_bytes()})
        );
    }
    let old = tree.checkpoint_at(n / 3)?;
    let new = tree.checkpoint_at(n)?;
    let start = Instant::now();
    let proof = tree.prove_consistency(n / 3, n)?;
    let prove_ns = start.elapsed().as_nanos();
    let (direct, batched) = pair(
        round,
        || vk.verify_consistency(black_box(&old), black_box(&new), black_box(&proof)),
        || {
            vk.verify_consistency_batched(
                black_box(&old),
                black_box(&new),
                black_box(&proof),
                &mut OsRng,
            )
        },
    )?;
    println!(
        "{}",
        json!({"operation":"consistency","scheme":"forest","mode":mode,
        "schedule":schedule,"round":round,"old":n/3,"new":n,"prove_ns":prove_ns,
        "direct_verify_ns":direct,"batched_verify_ns":batched,"proof_bytes":proof.logical_bytes()})
    );
    Ok([old, new])
}

fn candidates(round: u64, schedule: &str, widths: &[usize]) -> ats::Result<()> {
    let mut rng = StdRng::seed_from_u64(2801 + round);
    let degree = *widths.iter().max().unwrap();
    let start = Instant::now();
    let a = PublicPowers::insecure_test_setup(degree, &mut rng)?;
    let b = PublicPowers::insecure_test_setup(degree, &mut rng)?;
    let generation_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let a = PublicPowers::from_points(a.g1_powers().to_vec(), a.g2_powers().to_vec())?;
    let b = PublicPowers::from_points(b.g1_powers().to_vec(), b.g2_powers().to_vec())?;
    let validation_ns = start.elapsed().as_nanos();
    println!(
        "{}",
        json!({"operation":"shared_setup","round":round,"schedule":schedule,
        "widths":widths,"generation_ns":generation_ns,"validation_ns":validation_ns,"production_setup":false})
    );
    let order = if round % 2 == 0 {
        ["derived_on_use", "precomputed"]
    } else {
        ["precomputed", "derived_on_use"]
    };
    let mut previous = None;
    for mode in order {
        let start = Instant::now();
        let mut p = GeneralParameters::from_shared_powers(widths, &a, &b)?;
        let derivation_ns = start.elapsed().as_nanos();
        let precomputation_ns = if mode == "precomputed" {
            let start = Instant::now();
            p.precompute_opening_updates();
            start.elapsed().as_nanos()
        } else {
            0
        };
        println!(
            "{}",
            json!({"operation":"prover_setup","round":round,"schedule":schedule,
            "mode":mode,"derivation_ns":derivation_ns,"precomputation_ns":precomputation_ns,
            "extra_g1_elements":p.opening_update_table_points(),"production_setup":false})
        );
        let checkpoints = candidate(&p, mode, schedule, round)?;
        if let Some(expected) = previous {
            assert_eq!(checkpoints, expected);
        }
        previous = Some(checkpoints);
    }
    Ok(())
}

fn hash_baselines(round: u64) -> ats::Result<()> {
    let n = 4096u64;
    let mut tree = log::Log::new();
    let start = Instant::now();
    for index in 0..n {
        tree.append(black_box(&index.to_be_bytes()))?;
        black_box(tree.checkpoint());
    }
    let append_with_root_ns = start.elapsed().as_nanos() as f64 / n as f64;
    println!(
        "{}",
        json!({"operation":"summary","scheme":"cached_rfc_hash_tree","round":round,
        "n":n,"append_with_root_ns":append_with_root_ns,"cached_hashes":tree.stored_hashes()})
    );
    for (size, index) in [(n, 0), (n, n / 2), (n, n - 1), (n / 3, 0)] {
        let cp = tree.checkpoint_at(size)?;
        let start = Instant::now();
        let proof = tree.prove_inclusion(index, size)?;
        let prove_ns = start.elapsed().as_nanos();
        let verify_ns = measure(
            || log::verify_inclusion(&cp, index, &index.to_be_bytes(), black_box(&proof)),
            200,
        )?;
        println!(
            "{}",
            json!({"operation":"inclusion","scheme":"cached_rfc_hash_tree","round":round,
            "size":size,"index":index,"prove_ns":prove_ns,"verify_ns":verify_ns,"proof_bytes":32*proof.siblings.len()})
        );
    }
    let old = tree.checkpoint_at(n / 3)?;
    let new = tree.checkpoint_at(n)?;
    let start = Instant::now();
    let proof = tree.prove_consistency(n / 3, n)?;
    let prove_ns = start.elapsed().as_nanos();
    let verify_ns = measure(
        || log::verify_consistency(&old, &new, black_box(&proof)),
        200,
    )?;
    println!(
        "{}",
        json!({"operation":"consistency","scheme":"cached_rfc_hash_tree","round":round,
        "old":n/3,"new":n,"prove_ns":prove_ns,"verify_ns":verify_ns,
        "proof_bytes":32*(proof.old_frontier.len()+proof.suffix.len())})
    );
    let mut belt = belt::Belt::default();
    let start = Instant::now();
    for index in 0..n {
        belt.append(black_box(&index.to_be_bytes()))?;
        black_box(belt.root());
    }
    let append_with_root_ns = start.elapsed().as_nanos() as f64 / n as f64;
    assert_eq!(belt.len(), n);
    println!(
        "{}",
        json!({"operation":"summary","scheme":"published_belt_topology","round":round,
        "n":n,"append_with_root_ns":append_with_root_ns,"archive_hashes":belt.archived_hashes(),
        "archive_allocated_bytes":belt.archive_allocated_bytes(),"manager_allocated_bytes":belt.manager_allocated_bytes(),
        "internal_hashes":belt.internal_hashes(),"max_append_hashes":belt.max_append_hashes(),
        "peak_count":belt.peak_count(),"range_count":belt.range_count(),"proof_serving_implemented":false})
    );
    Ok(())
}

fn main() -> ats::Result<()> {
    for round in 0..3 {
        if round % 2 == 1 {
            hash_baselines(round)?;
        }
        let order = if round % 2 == 0 {
            ["shallow", "linear_cache"]
        } else {
            ["linear_cache", "shallow"]
        };
        for schedule in order {
            let widths: &[usize] = if schedule == "shallow" {
                &[2, 2, 4, 16, 32]
            } else {
                &[2, 2, 2, 2, 4, 8, 16]
            };
            candidates(round, schedule, widths)?;
        }
        if round % 2 == 0 {
            hash_baselines(round)?;
        }
    }
    Ok(())
}
