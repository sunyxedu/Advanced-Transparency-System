//! Matched general historical queries for the RFC tree and belt reference.
#[path = "support/belt.rs"]
mod belt;
#[path = "support/belt_proofs.rs"]
mod proofs;

use ats::log;
use belt::Belt;
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn measure<T>(mut f: impl FnMut() -> ats::Result<T>) -> ats::Result<u128> {
    let start = Instant::now();
    for _ in 0..200 {
        black_box(f()?);
    }
    Ok(start.elapsed().as_nanos() / 200)
}

fn run_belt(round: u64, n: u64) -> ats::Result<()> {
    let mut tree = Belt::default();
    let start = Instant::now();
    for index in 0..n {
        tree.append(black_box(&index.to_be_bytes()))?;
        black_box(tree.root());
    }
    let append_ns = start.elapsed().as_nanos() as f64 / n as f64;
    assert_eq!(tree.len(), n);
    println!(
        "{}",
        json!({"operation":"summary","scheme":"belt_reference","round":round,"n":n,
        "append_with_root_ns":append_ns,"archive_hashes":tree.archived_hashes(),
        "archive_allocated_bytes":tree.archive_allocated_bytes(),"manager_allocated_bytes":tree.manager_allocated_bytes(),
        "internal_hashes":tree.internal_hashes(),"max_append_hashes":tree.max_append_hashes(),
        "peak_count":tree.peak_count(),"range_count":tree.range_count(),"raw_records_retained":false,
        "proof_serving_implemented":true,"new_sota_claim":false})
    );
    for size in [n, n / 3] {
        for index in [0, size / 2, size - 1] {
            let checkpoint_ns = measure(|| tree.checkpoint_at(black_box(size)))?;
            let cp = tree.checkpoint_at(size)?;
            let prove_ns = measure(|| tree.prove_inclusion(black_box(index), black_box(size)))?;
            let proof = tree.prove_inclusion(index, size)?;
            let verify_ns = measure(|| {
                proofs::verify_inclusion(
                    black_box(&cp),
                    index,
                    &index.to_be_bytes(),
                    black_box(&proof),
                )
            })?;
            println!(
                "{}",
                json!({"operation":"inclusion","scheme":"belt_reference","round":round,
                "n":n,"size":size,"index":index,"checkpoint_ns":checkpoint_ns,"prove_ns":prove_ns,
                "verify_ns":verify_ns,"proof_bytes":32*proof.siblings.len()})
            );
        }
    }
    for (old, new) in [
        (n - 1, n),
        (n / 3, n),
        (n / 3, n / 3 + 1),
        (n / 2, n - 1),
        (1, n),
    ] {
        let a = tree.checkpoint_at(old)?;
        let b = tree.checkpoint_at(new)?;
        let prove_ns = measure(|| tree.prove_consistency(black_box(old), black_box(new)))?;
        let proof = tree.prove_consistency(old, new)?;
        let verify_ns = measure(|| {
            proofs::verify_consistency(black_box(&a), black_box(&b), black_box(&proof))
        })?;
        println!(
            "{}",
            json!({"operation":"consistency","scheme":"belt_reference","round":round,
            "n":n,"old":old,"new":new,"prove_ns":prove_ns,"verify_ns":verify_ns,"proof_bytes":32*proof.nodes.len()})
        );
    }
    Ok(())
}

fn run_rfc(round: u64, n: u64) -> ats::Result<()> {
    let mut tree = log::Log::new();
    let start = Instant::now();
    for index in 0..n {
        tree.append(black_box(&index.to_be_bytes()))?;
        black_box(tree.checkpoint());
    }
    let append_ns = start.elapsed().as_nanos() as f64 / n as f64;
    println!(
        "{}",
        json!({"operation":"summary","scheme":"cached_rfc_hash_tree","round":round,"n":n,
        "append_with_root_ns":append_ns,"archive_hashes":tree.stored_hashes(),"raw_records_retained":false})
    );
    for size in [n, n / 3] {
        for index in [0, size / 2, size - 1] {
            let checkpoint_ns = measure(|| tree.checkpoint_at(black_box(size)))?;
            let cp = tree.checkpoint_at(size)?;
            let prove_ns = measure(|| tree.prove_inclusion(black_box(index), black_box(size)))?;
            let proof = tree.prove_inclusion(index, size)?;
            let verify_ns = measure(|| {
                log::verify_inclusion(
                    black_box(&cp),
                    index,
                    &index.to_be_bytes(),
                    black_box(&proof),
                )
            })?;
            println!(
                "{}",
                json!({"operation":"inclusion","scheme":"cached_rfc_hash_tree","round":round,
                "n":n,"size":size,"index":index,"checkpoint_ns":checkpoint_ns,"prove_ns":prove_ns,
                "verify_ns":verify_ns,"proof_bytes":32*proof.siblings.len()})
            );
        }
    }
    for (old, new) in [
        (n - 1, n),
        (n / 3, n),
        (n / 3, n / 3 + 1),
        (n / 2, n - 1),
        (1, n),
    ] {
        let a = tree.checkpoint_at(old)?;
        let b = tree.checkpoint_at(new)?;
        let prove_ns = measure(|| tree.prove_consistency(black_box(old), black_box(new)))?;
        let proof = tree.prove_consistency(old, new)?;
        let verify_ns =
            measure(|| log::verify_consistency(black_box(&a), black_box(&b), black_box(&proof)))?;
        println!(
            "{}",
            json!({"operation":"consistency","scheme":"cached_rfc_hash_tree","round":round,
            "n":n,"old":old,"new":new,"prove_ns":prove_ns,"verify_ns":verify_ns,
            "proof_bytes":32*(proof.old_frontier.len()+proof.suffix.len())})
        );
    }
    Ok(())
}

fn main() -> ats::Result<()> {
    for round in 0..3 {
        let sizes = if round % 2 == 0 {
            [4096, 65536, 1048576]
        } else {
            [1048576, 65536, 4096]
        };
        for n in sizes {
            if round % 2 == 0 {
                run_belt(round, n)?;
                run_rfc(round, n)?;
            } else {
                run_rfc(round, n)?;
                run_belt(round, n)?;
            }
        }
    }
    Ok(())
}
