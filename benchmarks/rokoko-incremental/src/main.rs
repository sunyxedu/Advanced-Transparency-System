//! Arithmetic/cost screen using a pinned upstream Rust commitment implementation.
//! This is not a transparency log, PCS verifier, or secure parameter selection.

use std::{hint::black_box, mem::size_of, time::Instant};

use rokoko::{
    common::{
        config::{DEGREE, MOD_Q},
        decomposition::decompose,
        init_common,
        matrix::VerticallyAlignedMatrix,
        norms::inf_norm,
        ring_arithmetic::{seed_rng, Representation, RingElement},
    },
    protocol::{
        commitment::{
            commit_basic, recursive_commit, BasicCommitment, Placement, Prefix, RecursionConfig,
            RecursiveCommitmentWithAux,
        },
        crs::CRS,
    },
};
use serde_json::json;

const BASIC_RANK: usize = 6;
const BASE_LOG: usize = 7;
const CHUNKS: usize = 8;

fn configuration(width: usize) -> RecursionConfig {
    RecursionConfig {
        decomposition_base_log: BASE_LOG,
        decomposition_chunks: CHUNKS,
        rank: 2,
        placements: (0..BASIC_RANK)
            .map(|_| {
                Placement::single(
                    width * CHUNKS,
                    Prefix {
                        prefix: 0,
                        length: 0,
                    },
                )
            })
            .collect(),
        next: Some(Box::new(RecursionConfig {
            decomposition_base_log: BASE_LOG,
            decomposition_chunks: CHUNKS,
            rank: 1,
            placements: vec![Placement::single(
                2 * CHUNKS,
                Prefix {
                    prefix: 0,
                    length: 0,
                },
            )],
            next: None,
        })),
    }
}

// Only the dimensions of placements enter upstream commitment computation.
// The dummy prefixes above are NOT a configuration for its opening protocol.
fn update_recursive(
    crs: &CRS,
    config: &RecursionConfig,
    state: &mut RecursiveCommitmentWithAux,
    replacements: &[(usize, RingElement)],
) {
    let row_len = config.row_len();
    let padded = config.padded_chunks();
    let ck = crs.ck_for_wit_dim(config.committed_len());
    let mut product = RingElement::zero(Representation::IncompleteNTT);
    for (input_index, new_value) in replacements {
        let row = input_index / row_len;
        let col = input_index % row_len;
        assert!(row < config.placements.len());
        let digits = decompose(
            std::slice::from_ref(new_value),
            config.decomposition_base_log as u64,
            config.decomposition_chunks,
        );
        for (digit_index, new_digit) in digits.into_iter().enumerate() {
            let offset = row * row_len * padded + digit_index * row_len + col;
            let difference = &new_digit - &state.committed_data[offset];
            for (output, key) in state.commitment.iter_mut().zip(ck) {
                product *= (&key.preprocessed_row[offset], &difference);
                *output += &product;
            }
            state.committed_data[offset] = new_digit;
        }
    }
    if let (Some(next_config), Some(next_state)) = (&config.next, &mut state.next) {
        let next_replacements: Vec<_> = state.commitment.iter().cloned().enumerate().collect();
        update_recursive(crs, next_config, next_state, &next_replacements);
    } else {
        assert!(config.next.is_none() && state.next.is_none());
    }
}

fn replace(
    crs: &CRS,
    config: &RecursionConfig,
    witness: &mut VerticallyAlignedMatrix<RingElement>,
    basic: &mut BasicCommitment,
    recursive: &mut RecursiveCommitmentWithAux,
    index: usize,
    value: RingElement,
) {
    let row = index % witness.height;
    let col = index / witness.height;
    assert!(col < witness.width);
    let delta = &value - &witness.data[index];
    let ck = crs.ck_for_wit_dim(witness.height);
    let mut product = RingElement::zero(Representation::IncompleteNTT);
    let mut replacements = Vec::with_capacity(BASIC_RANK);
    for (output_row, key) in ck.iter().take(BASIC_RANK).enumerate() {
        product *= (&key.preprocessed_row[row], &delta);
        basic[(output_row, col)] += &product;
        replacements.push((
            output_row * witness.width + col,
            basic[(output_row, col)].clone(),
        ));
    }
    witness.data[index] = value;
    update_recursive(crs, config, recursive, &replacements);
}

fn assert_same_recursive(a: &RecursiveCommitmentWithAux, b: &RecursiveCommitmentWithAux) {
    assert_eq!(a.decomposition_base_log, b.decomposition_base_log);
    assert_eq!(a.decomposition_chunks, b.decomposition_chunks);
    assert_eq!(a.committed_data, b.committed_data);
    assert_eq!(a.commitment, b.commitment);
    // This is only the observed canonical digit bound, not a protocol norm theorem.
    assert!(inf_norm(&a.committed_data) <= (1 << (a.decomposition_base_log - 1)));
    match (&a.next, &b.next) {
        (Some(a), Some(b)) => assert_same_recursive(a, b),
        (None, None) => (),
        _ => panic!("recursive shape mismatch"),
    }
}

fn cached_elements(state: &RecursiveCommitmentWithAux) -> usize {
    state.committed_data.len()
        + state.commitment.len()
        + state.next.as_ref().map_or(0, |next| cached_elements(next))
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 5, "usage: screen HEIGHT WIDTH UPDATES SEED");
    let height: usize = args[1].parse().expect("height");
    let width: usize = args[2].parse().expect("width");
    let updates: usize = args[3].parse().expect("updates");
    assert!(height.is_power_of_two() && height >= 2 && width.is_power_of_two());
    assert!((8..=4096).contains(&updates));
    let n = height.checked_mul(width).expect("matrix size");
    assert!(
        n <= 1 << 20,
        "screen limits allocation to 2^20 ring elements"
    );

    let init_start = Instant::now();
    init_common();
    seed_rng(&args[4]);
    let initialization_ns = init_start.elapsed().as_nanos();
    let config = configuration(width);
    let max_key_len = height.max(config.committed_len()).max(2 * CHUNKS);
    let setup_start = Instant::now();
    let crs = CRS::gen_crs(max_key_len, BASIC_RANK);
    let setup_ns = setup_start.elapsed().as_nanos();
    let witness_start = Instant::now();
    let mut witness = VerticallyAlignedMatrix {
        data: (0..n)
            .map(|_| RingElement::random_bounded(Representation::IncompleteNTT, 1 << 15))
            .collect(),
        height,
        width,
        used_cols: width,
    };
    let witness_generation_ns = witness_start.elapsed().as_nanos();
    let first_start = Instant::now();
    let mut basic = commit_basic(&crs, &witness, BASIC_RANK);
    let initial_basic_ns = first_start.elapsed().as_nanos();
    let recursive_start = Instant::now();
    let mut recursive = recursive_commit(&crs, &config, &basic.data);
    let initial_recursive_ns = recursive_start.elapsed().as_nanos();
    let initial_first = witness.data[0].clone();
    let initial_last = witness.data[n - 1].clone();

    let mut update_ns = Vec::with_capacity(updates);
    let mut recompute_ns = Vec::new();
    let mut recompute_update_numbers = Vec::new();
    let mut equality_checks = 0;
    for iteration in 0..updates {
        // Include endpoints, repeat edits, exact reversals, and interior positions.
        let index = match iteration % 8 {
            0 | 1 => 0,
            2 | 3 => n - 1,
            _ => iteration.wrapping_mul(0x9e3779b1) % n,
        };
        let value = match iteration % 8 {
            1 => initial_first.clone(),
            3 => initial_last.clone(),
            6 => RingElement::zero(Representation::IncompleteNTT),
            _ => RingElement::random_bounded(Representation::IncompleteNTT, 1 << 15),
        };
        let start = Instant::now();
        replace(
            &crs,
            &config,
            &mut witness,
            &mut basic,
            &mut recursive,
            index,
            value,
        );
        black_box(recursive.most_inner_commitment());
        update_ns.push(start.elapsed().as_nanos());

        // Recompute all state after the four endpoint/reversal edits and every
        // eighth subsequent edit. Checking every cached digit is outside timing.
        if iteration < 4 || (iteration + 1) % 8 == 0 || iteration + 1 == updates {
            let start = Instant::now();
            let expected_basic = commit_basic(&crs, &witness, BASIC_RANK);
            let expected_recursive = recursive_commit(&crs, &config, &expected_basic.data);
            black_box(expected_recursive.most_inner_commitment());
            recompute_ns.push(start.elapsed().as_nanos());
            recompute_update_numbers.push(iteration + 1);
            assert_eq!(basic, expected_basic);
            assert_same_recursive(&recursive, &expected_recursive);
            equality_checks += 1;
        }
    }

    let expanded_key_elements: usize = crs
        .cks
        .iter()
        .flatten()
        .map(|row| row.preprocessed_row.len())
        .sum();
    let structured_key_elements: usize = crs
        .structured_cks
        .iter()
        .flatten()
        .map(|row| row.tensor_layers.len())
        .sum();
    let recursive_elements = cached_elements(&recursive);
    let ring_bytes = size_of::<RingElement>();
    println!(
        "{}",
        json!({
            "schema": "ats-rokoko-incremental-screen-v1",
        "upstream_revision": env!("ROKOKO_REVISION"),
            "scope": "commitment arithmetic only; no opening, prefix proof, log, or security certification",
            "seed": args[4],
            "height": height, "width": width, "native_ring_cells": n,
            "ring_degree": DEGREE, "modulus": MOD_Q,
            "basic_rank": BASIC_RANK, "recursive_ranks": [2, 1],
            "digit_base_log": BASE_LOG, "digit_chunks": CHUNKS,
            "initialization_ns": initialization_ns, "setup_ns": setup_ns,
            "witness_generation_ns": witness_generation_ns,
            "initial_basic_ns": initial_basic_ns, "initial_recursive_ns": initial_recursive_ns,
            "updates": updates, "update_ns": update_ns, "recompute_ns": recompute_ns,
            "recompute_update_numbers": recompute_update_numbers,
            "full_state_equality_checks": equality_checks,
            "ring_inline_bytes": ring_bytes,
            "witness_elements": witness.data.len(),
            "basic_cache_elements": basic.data.len(),
            "recursive_cache_elements": recursive_elements,
            "expanded_key_elements": expanded_key_elements,
            "structured_key_elements": structured_key_elements,
            "retained_ring_payload_bytes": (witness.data.len() + basic.data.len()
                + recursive_elements + expanded_key_elements + structured_key_elements) * ring_bytes,
            "root_ring_elements": recursive.most_inner_commitment().len(),
            "ring_multiplications_per_replacement": BASIC_RANK + BASIC_RANK * CHUNKS * 2 + 2 * CHUNKS,
            "storage_exclusions": "allocator/vector metadata, process/code pages, scratch state, historic checkpoints and all proof archives; no log records are encoded",
            "timing_exclusions": "replacement generation, initialization/setup, initial commitment, reference recomputation, norm/equality checks, historical proofs"
        })
    );
}
