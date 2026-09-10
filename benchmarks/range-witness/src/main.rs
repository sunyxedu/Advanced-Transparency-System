#![forbid(unsafe_code)]

use ats_range_witness_screen::decompose;
use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{env, hint::black_box, process, time::Instant};

fn fixture(bits: u64, seed: u64) -> BigUint {
    let mut bytes = Vec::with_capacity(bits.div_ceil(8) as usize);
    for counter in 0_u64.. {
        let mut hash = Sha256::new();
        hash.update(b"ATS range witness arithmetic fixture v1");
        hash.update(bits.to_be_bytes());
        hash.update(seed.to_be_bytes());
        hash.update(counter.to_be_bytes());
        bytes.extend_from_slice(&hash.finalize());
        if bytes.len() >= bits.div_ceil(8) as usize {
            break;
        }
    }
    bytes.truncate(bits.div_ceil(8) as usize);
    let mut value = BigUint::from_bytes_le(&bytes);
    value &= (BigUint::from(1_u8) << bits) - 1_u8;
    value.set_bit(bits - 1, true);
    value
}

fn timed(n: &BigUint, recursive: bool) -> (Vec<BigUint>, u128) {
    let start = Instant::now();
    let roots = decompose(black_box(n), recursive);
    let elapsed = start.elapsed().as_nanos();
    black_box(&roots);
    (roots, elapsed)
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(
            "usage: ats-range-witness-screen BITS SEED recursive-first|newton-first".into(),
        );
    }
    let bits: u64 = args[0].parse().map_err(|_| "BITS must be an integer")?;
    let seed: u64 = args[1].parse().map_err(|_| "SEED must be an integer")?;
    if !(256..=1_048_576).contains(&bits) {
        return Err("BITS must lie in 256..=1048576".into());
    }
    let recursive_first = match args[2].as_str() {
        "recursive-first" => true,
        "newton-first" => false,
        _ => return Err("order must be recursive-first or newton-first".into()),
    };
    // Equal, unmeasured warm-up; complete timed outputs are checked below.
    let warmup = fixture(1024, seed);
    assert_eq!(decompose(&warmup, true), decompose(&warmup, false));
    let mut rows = Vec::new();
    for sample in 0..3_u64 {
        let input = fixture(bits, seed.wrapping_add(sample));
        let first = recursive_first != (sample % 2 == 1);
        let (a, a_ns) = timed(&input, first);
        let (b, b_ns) = timed(&input, !first);
        assert_eq!(a, b, "greedy witnesses differ");
        assert_eq!(a.iter().map(|s| s * s).sum::<BigUint>(), input);
        let root_bits: Vec<_> = a.iter().map(BigUint::bits).collect();
        let packed_bits: u64 = root_bits.iter().sum();
        assert!(packed_bits <= bits + 2 * a.len() as u64);
        rows.push(json!({
            "sample": sample,
            "fixture_sha256": format!("{:x}", Sha256::digest(input.to_bytes_be())),
            "input_bits": input.bits(),
            "first": if first { "recursive" } else { "num_bigint_newton" },
            "recursive_ns": if first { a_ns } else { b_ns },
            "num_bigint_newton_ns": if first { b_ns } else { a_ns },
            "square_count": a.len(),
            "root_bit_lengths": root_bits,
            "packed_root_bits": packed_bits,
            "minimal_root_bytes": a.iter().map(|s| s.bits().div_ceil(8)).sum::<u64>(),
            "same_witness_and_exact_sum": true
        }));
    }
    println!(
        "{}",
        json!({
            "schema": "ats-range-witness-arithmetic-v1",
            "scope": "greedy sum-of-squares witness construction only; no range proof or log protocol",
            "bits": bits,
            "seed": seed,
            "initial_order": args[2],
            "rows": rows
        })
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        process::exit(2);
    }
}
