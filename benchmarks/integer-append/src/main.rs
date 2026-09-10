//! Paired arithmetic screen for C_n = g^(sum_i v_i alpha^i) modulo an odd fixture.
//! No RSA setup, unknown-order security claim, prefix proof, or PCS implementation.

use std::{hint::black_box, time::Instant};

use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};

const MODULUS_BYTES: usize = 384;
const Q_DECIMAL: &[u8] =
    b"52435875175126190479447740508185965837690552500527637822603658699938581184513";

fn fixture_modulus(seed: &str) -> BigUint {
    let mut bytes = Vec::with_capacity(MODULUS_BYTES);
    for block in 0_u64..12 {
        let mut hash = Sha256::new();
        hash.update(b"ats/integer-screen/modulus/v1");
        hash.update(seed.as_bytes());
        hash.update(block.to_le_bytes());
        bytes.extend_from_slice(&hash.finalize());
    }
    bytes[0] |= 0x80;
    bytes[MODULUS_BYTES - 1] |= 1;
    BigUint::from_bytes_be(&bytes)
}

fn digit(record: &[u8], q: &BigUint) -> BigUint {
    let mut hash = Sha512::new();
    hash.update(b"ats/integer-screen/record/v1");
    hash.update(record);
    BigUint::from_bytes_be(&hash.finalize()) % q
}

fn checkpoint(root: &BigUint, length: usize) -> [u8; MODULUS_BYTES + 8] {
    let mut out = [0; MODULUS_BYTES + 8];
    out[..8].copy_from_slice(&(length as u64).to_be_bytes());
    let encoded = root.to_bytes_be();
    assert!(encoded.len() <= MODULUS_BYTES);
    out[MODULUS_BYTES + 8 - encoded.len()..].copy_from_slice(&encoded);
    out
}

struct Run {
    checkpoints: Vec<[u8; MODULUS_BYTES + 8]>,
    append_ns: Vec<u128>,
    basis_refresh_ns: Vec<u128>,
    next_basis: Option<BigUint>,
}

fn run(
    records: &[[u8; 32]],
    q: &BigUint,
    alpha: &BigUint,
    modulus: &BigUint,
    precomputed: Option<&[BigUint]>,
) -> Run {
    let mut root = BigUint::from(1_u32);
    let mut current_basis = BigUint::from(2_u32);
    let mut result = Run {
        checkpoints: Vec::with_capacity(records.len()),
        append_ns: Vec::with_capacity(records.len()),
        basis_refresh_ns: Vec::with_capacity(records.len()),
        next_basis: None,
    };
    for (index, record) in records.iter().enumerate() {
        let start = Instant::now();
        let value = digit(record, q);
        let basis = precomputed.map_or(&current_basis, |table| &table[index]);
        root = (root * basis.modpow(&value, modulus)) % modulus;
        let published = checkpoint(&root, index + 1);
        let refresh_start = Instant::now();
        if precomputed.is_none() {
            current_basis = current_basis.modpow(alpha, modulus);
        }
        let refresh = refresh_start.elapsed().as_nanos();
        black_box(&published);
        result.append_ns.push(start.elapsed().as_nanos());
        result
            .basis_refresh_ns
            .push(if precomputed.is_none() { refresh } else { 0 });
        result.checkpoints.push(published);
    }
    if precomputed.is_none() {
        result.next_basis = Some(current_basis);
    }
    result
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        5,
        "usage: screen LOG2_CAPACITY APPENDS SEED ORDER"
    );
    let dimension: u32 = args[1].parse().expect("log2 capacity");
    let appends: usize = args[2].parse().expect("append count");
    assert!((4..=24).contains(&dimension));
    assert!((4..=64).contains(&appends) && appends <= (1 << dimension));
    assert!(matches!(args[4].as_str(), "stream-first" | "cached-first"));
    let q = BigUint::parse_bytes(Q_DECIMAL, 10).expect("fixed prime decimal");
    assert_eq!(q.bits(), 255);
    let setup_start = Instant::now();
    let modulus = fixture_modulus(&args[3]);
    assert_eq!(modulus.bits(), (MODULUS_BYTES * 8) as u64);
    let k = 7 * dimension;
    let alpha = q.pow(k);
    let parameter_derivation_ns = setup_start.elapsed().as_nanos();
    let records: Vec<[u8; 32]> = (0..appends)
        .map(|i| {
            let mut hash = Sha256::new();
            hash.update(b"ats/integer-screen/input/v1");
            hash.update(args[3].as_bytes());
            hash.update((i as u64).to_le_bytes());
            hash.finalize().into()
        })
        .collect();

    // Precompute exactly the tested prefix and its next basis. This is not a
    // table for the full provisioned capacity, which can be much larger.
    let precompute_start = Instant::now();
    let mut basis = BigUint::from(2_u32);
    let mut table = Vec::with_capacity(appends);
    for _ in 0..appends {
        table.push(basis.clone());
        basis = basis.modpow(&alpha, &modulus);
    }
    let precompute_ns = precompute_start.elapsed().as_nanos();
    let (stream, cached) = if args[4] == "stream-first" {
        let stream = run(&records, &q, &alpha, &modulus, None);
        let cached = run(&records, &q, &alpha, &modulus, Some(&table));
        (stream, cached)
    } else {
        let cached = run(&records, &q, &alpha, &modulus, Some(&table));
        let stream = run(&records, &q, &alpha, &modulus, None);
        (stream, cached)
    };
    assert_eq!(stream.checkpoints, cached.checkpoints);
    assert_eq!(stream.next_basis.as_ref(), Some(&basis));

    // Independently form the whole integer at selected historical endpoints
    // and compare with g^E. These expensive checks are outside append timing.
    let check_start = Instant::now();
    let mut whole_integer = BigUint::from(0_u32);
    let mut weight = BigUint::from(1_u32);
    let mut reference_checks = 0;
    for (i, record) in records.iter().enumerate() {
        whole_integer += digit(record, &q) * &weight;
        weight *= &alpha;
        if i == 0 || i + 1 == appends / 2 || i + 1 == appends {
            let expected = BigUint::from(2_u32).modpow(&whole_integer, &modulus);
            assert_eq!(checkpoint(&expected, i + 1), stream.checkpoints[i]);
            reference_checks += 1;
        }
    }
    let reference_ns = check_start.elapsed().as_nanos();
    let table_payload: usize = table.iter().map(|x| x.to_bytes_be().len()).sum();
    println!(
        "{}",
        json!({
            "schema": "ats-integer-append-screen-v1",
            "scope": "modular arithmetic fixture only; no cryptographic security or proof implementation",
            "seed": args[3], "order": args[4], "log2_capacity": dimension,
            "appends": appends, "k": k, "field_q": q.to_str_radix(10),
            "alpha_bits": alpha.bits(), "modulus_bits": modulus.bits(),
            "modulus_hex": modulus.to_str_radix(16),
            "parameter_derivation_ns": parameter_derivation_ns,
            "prefix_basis_precomputation_ns": precompute_ns,
            "stream_append_ns": stream.append_ns,
            "stream_basis_refresh_ns": stream.basis_refresh_ns,
            "cached_append_ns": cached.append_ns,
            "paired_checkpoints": appends,
            "whole_integer_reference_checks": reference_checks,
            "whole_integer_reference_ns": reference_ns,
            "final_integer_bits": whole_integer.bits(),
            "basis_table_entries": table.len(),
            "basis_table_minimal_encoding_bytes": table_payload,
            "full_capacity_fixed_width_basis_bytes": (1_u64 << dimension) * MODULUS_BYTES as u64,
            "checkpoint_encoding_bytes": MODULUS_BYTES + 8,
            "root_encoding_bytes": MODULUS_BYTES,
            "input_record_bytes": 32,
            "record_storage_bytes": records.len() * 32,
            "timing_scope": "record hash-to-digit, root exponentiation/multiplication, fixed-width checkpoint encoding; stream also refreshes the next basis, including after the final sample",
            "storage_scope": "table payload is for the tested prefix only and excludes Vec/allocator overhead; full-capacity table size is a calculated fixed-width payload, not an allocated measurement; no proof archive exists",
            "validation_scope": "every paired checkpoint, final next basis, and three direct whole-integer exponentiations; no commitment binding or prefix verifier is checked"
        })
    );
}
