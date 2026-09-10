//! Isolated setup-arithmetic modes; no authenticated mask or log verifier.

#![forbid(unsafe_code)]

#[path = "support/complements.rs"]
mod complements;

use std::{hint::black_box, time::Instant};

use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};

const MODULUS_BYTES: usize = 384;

fn fixture_modulus(seed: u64, purpose: &[u8]) -> BigUint {
    let mut bytes = Vec::with_capacity(MODULUS_BYTES);
    for block in 0..12_u64 {
        let mut hash = Sha256::new();
        hash.update(b"ats/mask-complements/modulus/v1");
        hash.update(purpose);
        hash.update(seed.to_be_bytes());
        hash.update(block.to_be_bytes());
        bytes.extend_from_slice(&hash.finalize());
    }
    bytes[0] |= 0x80;
    bytes[MODULUS_BYTES - 1] |= 1;
    BigUint::from_bytes_be(&bytes)
}

fn digest(table: &complements::Table) -> String {
    let mut h = Sha256::new();
    h.update(b"ats/mask-complements/output/v1");
    h.update((table.without.len() as u64).to_be_bytes());
    for item in std::iter::once(&table.full).chain(&table.without) {
        let bytes = item.to_bytes_be();
        assert!(bytes.len() <= MODULUS_BYTES);
        h.update(vec![0; MODULUS_BYTES - bytes.len()]);
        h.update(bytes);
    }
    format!("{:x}", h.finalize())
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        5,
        "usage: example BLOCKS BITS_PER_BLOCK SEED MODE"
    );
    let blocks: usize = args[1].parse().expect("block count");
    let block_bits: usize = args[2].parse().expect("bits per block");
    let seed: u64 = args[3].parse().expect("public fixture seed");
    assert!((1..=1_024).contains(&blocks));
    assert!((1..=256).contains(&block_bits));
    assert!(matches!(args[4].as_str(), "retained" | "recomputed"));
    let modulus = fixture_modulus(seed, b"accumulator");
    let value_modulus = fixture_modulus(seed, b"value");
    let base = BigUint::from(2_u8);

    let start = Instant::now();
    let mut h = Sha256::new();
    h.update(b"ats/mask-complements/value-base/v1");
    h.update(seed.to_be_bytes());
    let mut value_power = base.modpow(&BigUint::from_bytes_be(&h.finalize()), &value_modulus);
    let mut factors = Vec::with_capacity(blocks);
    for _ in 0..blocks {
        let mut block = BigUint::from(1_u8);
        for _ in 0..block_bits {
            block *= &value_power;
            value_power = (&value_power * &value_power) % &value_modulus;
        }
        factors.push(block);
    }
    let fixture_generation_ns = start.elapsed().as_nanos();
    let input_factor_bits: u64 = factors.iter().map(BigUint::bits).sum();

    let generate = |factors: &[BigUint]| {
        if args[4] == "retained" {
            complements::retained(factors, &base, &modulus)
        } else {
            complements::recomputed(factors, &base, &modulus)
        }
    };
    // Each process executes only its requested method, including warm-up.
    drop(generate(&factors[..blocks.min(2)]));
    let mut samples = Vec::new();
    let mut previous = None;
    for sample in 0..3 {
        let start = Instant::now();
        let table = generate(&factors);
        black_box(&table);
        let elapsed_ns = start.elapsed().as_nanos();
        let output_sha256 = digest(&table);
        if let Some((ref old_digest, old_stats)) = previous {
            assert_eq!(old_digest, &output_sha256);
            assert_eq!(old_stats, table.stats);
        }

        // Independent arithmetic checks run after timing. The per-entry power
        // relation is conformance evidence, not a cryptographic verifier.
        let all: BigUint = factors.iter().product();
        assert_eq!(table.full, base.modpow(&all, &modulus));
        for (witness, factor) in table.without.iter().zip(&factors) {
            assert_eq!(witness.modpow(factor, &modulus), table.full);
        }
        let mut direct_positions = vec![0, blocks / 2, blocks - 1];
        direct_positions.sort_unstable();
        direct_positions.dedup();
        for &position in &direct_positions {
            let others: BigUint = factors
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (i != position).then_some(s))
                .product();
            assert_eq!(table.without[position], base.modpow(&others, &modulus));
        }
        samples.push(json!({
            "sample": sample, "elapsed_ns": elapsed_ns, "output_sha256": output_sha256,
            "peak_live_product_bits": table.stats.peak_product_bits,
            "constructed_products": table.stats.constructed_products,
            "group_exponentiations": table.stats.group_exponentiations,
            "sum_exponent_bits": table.stats.exponent_bits,
            "full_product_bits": all.bits(),
            "all_complement_equations_checked": blocks,
            "direct_complement_positions": direct_positions,
            "full_digest_checked": true,
        }));
        previous = Some((output_sha256, table.stats));
    }
    println!(
        "{}",
        json!({
            "schema": "ats-mask-complements-screen-v1",
            "blocks": blocks, "bits_per_block": block_bits, "bit_positions": blocks * block_bits,
            "seed": seed, "mode": args[4], "samples": samples,
            "fixture_generation_ns": fixture_generation_ns,
            "input_factor_bits": input_factor_bits,
            "output_fixed_encoding_bytes": MODULUS_BYTES * (blocks + 1),
            "modulus_bits": modulus.bits(), "value_modulus_bits": value_modulus.bits(),
            "timed_region": "Full product construction, full digest, all complement digests, explicit payload instrumentation and release of product workspace. Excludes fixtures, warm-up, checks and output hashing.",
            "payload_scope": "Sum of minimal integer bit lengths of live Product wrappers, including leaf copies and explicit multiplication results. Excludes input vector, group elements, integer headers, limb rounding, allocator capacity, multiplication and modpow internals. Not a heap measurement.",
            "rss_scope": "Whole process for one method, including fixture generation, three samples and independent validation. The other method never executes in this process.",
            "security_scope": "Deterministic odd 3072-bit fixtures and a seeded power of two as the value base. No certified unknown-order setup, mask authentication, subset extractor or proof verifier.",
            "scope": "Setup arithmetic for all-but-one blocks; not record processing, query proving or general-log performance."
        })
    );
}
