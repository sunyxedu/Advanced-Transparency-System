//! Paired quotient-arithmetic screen. No accumulator or range-proof verifier.

#![forbid(unsafe_code)]

#[path = "support/quotient.rs"]
mod quotient;

use std::{hint::black_box, time::Instant};

use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};

const MODULUS_BYTES: usize = 384;

fn fixture_modulus(seed: u64, purpose: &[u8]) -> BigUint {
    let mut bytes = Vec::with_capacity(MODULUS_BYTES);
    for block in 0..12_u64 {
        let mut hash = Sha256::new();
        hash.update(b"ats/quotient-screen/modulus/v1");
        hash.update(purpose);
        hash.update(seed.to_be_bytes());
        hash.update(block.to_be_bytes());
        bytes.extend_from_slice(&hash.finalize());
    }
    bytes[0] |= 0x80;
    bytes[MODULUS_BYTES - 1] |= 1;
    BigUint::from_bytes_be(&bytes)
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 4, "usage: example BITS SEED ORDER");
    let bits: usize = args[1].parse().expect("bit positions");
    let seed: u64 = args[2].parse().expect("public fixture seed");
    assert!((8..=4_096).contains(&bits));
    assert!(matches!(
        args[3].as_str(),
        "stream-first" | "materialized-first"
    ));
    let modulus = fixture_modulus(seed, b"accumulator");
    let value_modulus = fixture_modulus(seed, b"value");
    let base = BigUint::from(2_u8);
    let challenge = BigUint::parse_bytes(
        b"52435875175126190479447740508185965837690552500527637822603658699938581184513",
        10,
    )
    .unwrap();

    let start = Instant::now();
    let mut value_power = base.clone();
    let mut factors = Vec::new();
    let mut selected = Vec::new();
    for position in 0..bits {
        let mut h = Sha256::new();
        h.update(b"ats/quotient-screen/selection/v1");
        h.update(seed.to_be_bytes());
        h.update((position as u64).to_be_bytes());
        if h.finalize()[0] & 1 == 1 {
            selected.push(position);
            factors.push(value_power.clone());
        }
        value_power = (&value_power * &value_power) % &value_modulus;
    }
    let fixture_generation_ns = start.elapsed().as_nanos();
    let input_payload_bytes: usize = factors.iter().map(|x| x.to_bytes_be().len()).sum();

    // Both sides use identical preconstructed input. Input generation is
    // excluded, and its retained payload is charged separately.
    let warm = &factors[..factors.len().min(2)];
    assert_eq!(
        quotient::streamed(warm, &base, &challenge, &modulus),
        quotient::materialized(warm, &base, &challenge, &modulus).0
    );
    let mut samples = Vec::new();
    for sample in 0..3 {
        let stream_first = (args[3] == "stream-first") ^ (sample % 2 == 1);
        let measure = |stream: bool| {
            let start = Instant::now();
            let (result, product_bits) = if stream {
                (
                    quotient::streamed(&factors, &base, &challenge, &modulus),
                    None,
                )
            } else {
                let (response, bits) =
                    quotient::materialized(&factors, &base, &challenge, &modulus);
                (response, Some(bits))
            };
            black_box(&result);
            (start.elapsed().as_nanos(), result, product_bits)
        };
        let first = measure(stream_first);
        let second = measure(!stream_first);
        let (streamed, materialized) = if stream_first {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(streamed.1, materialized.1);
        // A separately accumulated value validates the complete equation.
        let accumulator = factors
            .iter()
            .fold(BigUint::from(2_u8), |a, s| a.modpow(s, &modulus));
        let equation = (streamed.1.witness.modpow(&challenge, &modulus)
            * base.modpow(&streamed.1.remainder, &modulus))
            % &modulus;
        assert_eq!(equation, accumulator);
        samples.push(json!({
            "sample": sample, "stream_first": stream_first,
            "streamed_ns": streamed.0, "materialized_ns": materialized.0,
            "product_bits": materialized.2.unwrap(),
            "equal_response": true, "equation_accepted": true,
        }));
    }
    println!(
        "{}",
        json!({
            "schema": "ats-streamed-quotient-screen-v1",
            "bit_positions": bits, "selected_factors": factors.len(), "selected_positions": selected,
            "seed": seed, "initial_order": args[3], "samples": samples,
            "value_modulus_bits": value_modulus.bits(), "accumulator_modulus_bits": modulus.bits(),
            "challenge_bits": challenge.bits(), "input_factor_payload_bytes": input_payload_bytes,
            "fixture_generation_ns": fixture_generation_ns,
            "stream_state_bound_bits": 3072 + 255,
            "stream_intermediate_product_bound_bits": 3072 + 255,
            "stream_state_scope": "Bounds count the witness and remainder, or the remainder-times-factor temporary. They exclude inputs, parameters, other temporaries and modpow workspace; whole-process RSS is separate.",
            "timed_region": "Complete response arithmetic, including full product construction in the materialized method. Input/parameter construction, warm-up, comparisons and equation checks excluded.",
            "security_scope": "Public deterministic odd moduli and fixed challenge are arithmetic fixtures, not certified RSA groups, an unpredictable transcript, a range argument, or an accumulator proof system.",
            "scope": "Prior-art streaming arithmetic only. No log, proof authentication, extraction, wire verifier, or general-log performance claim."
        })
    );
}
