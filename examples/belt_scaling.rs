//! Prior-art append/root comparator. Historical proof tests share this target.
#[path = "support/belt.rs"]
mod belt;
#[cfg(test)]
#[path = "support/belt_proofs.rs"]
mod proofs;

use ats::log::Log;
use belt::Belt;
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn run_belt(round: usize, n: u64) -> ats::Result<()> {
    let mut belt = Belt::default();
    let start = Instant::now();
    for i in 0..n {
        belt.append(black_box(&i.to_be_bytes()))?;
        black_box(belt.root());
    }
    let elapsed = start.elapsed().as_nanos();
    assert_eq!(belt.len(), n);
    println!(
        "{}",
        json!({
            "operation": "append_and_publish_every_root", "scheme": "published_belt_topology",
            "round": round, "n": n, "total_ns": elapsed,
            "mean_ns": elapsed as f64 / n as f64,
            "internal_hashes": belt.internal_hashes(),
            "max_internal_hashes_per_append": belt.max_append_hashes(),
            "archive_hashes": belt.archived_hashes(),
            "archive_logical_bytes": 32 * belt.archived_hashes(),
            "archive_allocated_bytes": belt.archive_allocated_bytes(),
            "manager_allocated_bytes": belt.manager_allocated_bytes(),
            "live_peaks": belt.peak_count(), "live_ranges": belt.range_count(),
            "record_bytes": 8, "raw_records_retained": false,
            "proof_serving_implemented": false
        })
    );
    Ok(())
}

fn run_hash(round: usize, n: u64) -> ats::Result<()> {
    let mut log = Log::new();
    let start = Instant::now();
    for i in 0..n {
        log.append(black_box(&i.to_be_bytes()))?;
        black_box(log.checkpoint());
    }
    let elapsed = start.elapsed().as_nanos();
    // Append merging plus RFC root folding use popcount(i) internal hashes
    // for the insertion at zero-based index i. Count outside timed work.
    let internal_hashes: u64 = (0..n).map(|i| u64::from(i.count_ones())).sum();
    let max_internal_hashes = (0..n).map(u64::count_ones).max().unwrap_or(0);
    println!(
        "{}",
        json!({
            "operation": "append_and_publish_every_root", "scheme": "cached_rfc_hash_tree",
            "round": round, "n": n, "total_ns": elapsed,
            "mean_ns": elapsed as f64 / n as f64,
            "internal_hashes": internal_hashes,
            "max_internal_hashes_per_append": max_internal_hashes,
            "archive_hashes": log.stored_hashes(),
            "archive_logical_bytes": 32 * log.stored_hashes(),
            "record_bytes": 8, "raw_records_retained": false,
            "proof_serving_implemented": true
        })
    );
    Ok(())
}

fn main() -> ats::Result<()> {
    for round in 0..3 {
        for n in [4096, 65_536, 1_048_576] {
            if round % 2 == 0 {
                run_belt(round, n)?;
                run_hash(round, n)?;
            } else {
                run_hash(round, n)?;
                run_belt(round, n)?;
            }
        }
    }
    Ok(())
}
