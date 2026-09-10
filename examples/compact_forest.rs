//! Compare full and compact public tables with the same deferred forest proofs.
use ats::{
    algebraic::{
        forest::{ForestLog, ForestVerifier},
        general_log::GeneralParameters,
        setup::PublicPowers,
    },
    hash::Hash,
};
use rand::{
    SeedableRng,
    rngs::{OsRng, StdRng},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};

const WIDTHS: [usize; 8] = [2, 2, 2, 2, 4, 8, 16, 64];
const NAMES: [&str; 3] = ["full", "compact", "full_with_ordinary_cache"];

fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}
fn digest(bytes: &[u8]) -> String {
    ats::hash::hex(&Sha256::digest(bytes).into())
}
fn record(index: u64, seed: u64) -> [u8; 8] {
    (index ^ seed).to_be_bytes()
}

struct Run {
    output: Value,
    roots: Vec<Hash>,
    proofs: Vec<String>,
}

fn measure(p: &GeneralParameters, scheme: usize, n: u64, seed: u64) -> ats::Result<Run> {
    let start = Instant::now();
    let mut tree = ForestLog::new_deferred(p);
    let initialize_ns = ns(start);
    assert_eq!(tree.prefix_update_workspace_points(), 0);
    let verifier = ForestVerifier::new(p);
    let stops = [n / 2 - 1, n / 2, n / 2 + 1, n - 1, n];
    let mut samples = Vec::new();
    let mut roots = Vec::new();
    let mut proofs = Vec::new();
    let mut queries = Vec::new();
    let mut snapshots = Vec::new();
    let mut max_columns = 0;
    for i in 0..n {
        let bytes = record(i, seed);
        let start = Instant::now();
        tree.append(black_box(&bytes))?;
        let cp = black_box(tree.checkpoint());
        samples.push(ns(start));
        roots.push(cp.root);
        let status = tree.witness_maintenance();
        max_columns = max_columns.max(status.columns_last_append);
        assert!(status.pending_jobs <= p.height());
        if !stops.contains(&(i + 1)) {
            continue;
        }
        let workspace = tree.prefix_update_workspace_points();
        let generated = tree.prefix_update_entries_generated();
        assert!(workspace <= 2 * WIDTHS.iter().sum::<usize>());
        assert!(generated as u128 <= status.columns_serviced);
        snapshots.push(json!({"size":i+1,"retained_group_elements":tree.retained_group_elements(),"prefix_workspace_points":workspace,"prefix_entries_generated":generated,"allocated_nodes":tree.allocated_nodes(),"pending_columns":status.pending_columns,"columns_serviced":status.columns_serviced}));
        let now = i + 1;
        for (size, index) in [
            (now, 0),
            (now, now / 2),
            (now, now - 1),
            (now / 3, 0),
            (now / 3, now / 3 - 1),
        ] {
            let start = Instant::now();
            let cp = tree.checkpoint_at(black_box(size))?;
            let proof = black_box(tree.prove_inclusion(black_box(index), size)?);
            let query_ns = ns(start);
            assert_eq!(cp.root, roots[size as usize - 1]);
            let start = Instant::now();
            verifier.verify_inclusion_batched(
                &cp,
                index,
                &record(index, seed),
                &proof,
                &mut OsRng,
            )?;
            let verify_ns = ns(start);
            // Complete derived Debug representations are compared outside the
            // timer. They are only a conformance fingerprint, not a wire format.
            let representation = format!("{cp:?} {index} {proof:?}");
            queries.push(json!({"kind":"inclusion","at_size":now,"size":size,"index":index,"query_ns":query_ns,"verify_ns":verify_ns,"logical_proof_bytes":proof.logical_bytes(),"comparison_sha256":digest(representation.as_bytes())}));
            proofs.push(representation);
        }
        for (old, new) in [(now - 1, now), (now / 3, now), (now / 4, now / 2)] {
            let start = Instant::now();
            let a = tree.checkpoint_at(black_box(old))?;
            let b = tree.checkpoint_at(black_box(new))?;
            let proof = black_box(tree.prove_consistency(old, new)?);
            let query_ns = ns(start);
            assert_eq!(a.root, roots[old as usize - 1]);
            assert_eq!(b.root, roots[new as usize - 1]);
            let start = Instant::now();
            verifier.verify_consistency_batched(&a, &b, &proof, &mut OsRng)?;
            let verify_ns = ns(start);
            let representation = format!("{a:?} {b:?} {proof:?}");
            queries.push(json!({"kind":"consistency","at_size":now,"old":old,"new":new,"query_ns":query_ns,"verify_ns":verify_ns,"logical_proof_bytes":proof.logical_bytes(),"comparison_sha256":digest(representation.as_bytes())}));
            proofs.push(representation);
        }
        assert_eq!(status, tree.witness_maintenance());
        assert_eq!(generated, tree.prefix_update_entries_generated());
        assert_eq!(workspace, tree.prefix_update_workspace_points());
    }
    let status = tree.witness_maintenance();
    let released: u128 = tree
        .freeze_events()
        .iter()
        .zip(WIDTHS)
        .map(|(events, width)| u128::from(*events) * width as u128)
        .sum();
    assert_eq!(
        released,
        status.columns_serviced + status.pending_columns as u128
    );
    let mut roots_hash = Sha256::new();
    for root in &roots {
        roots_hash.update(root);
    }
    Ok(Run {
        output: json!({"scheme":NAMES[scheme],"initialize_ns":initialize_ns,"append_with_checkpoint_ns":samples,"queries":queries,"snapshots":snapshots,"all_roots_sha256":ats::hash::hex(&roots_hash.finalize().into()),"freeze_events":tree.freeze_events(),"max_columns_per_append":max_columns,"pending_columns":status.pending_columns,"columns_serviced":status.columns_serviced,"raw_record_bytes":8*n}),
        roots,
        proofs,
    })
}

fn main() -> ats::Result<()> {
    let seed: u64 = std::env::args()
        .nth(1)
        .expect("public seed")
        .parse()
        .expect("u64 seed");
    let n: u64 = std::env::args()
        .nth(2)
        .map_or(Ok(16384), |x| x.parse())
        .expect("record count");
    assert!((16..=524288).contains(&n));
    let order: Vec<_> = (0..3).map(|i| (i + (seed % 3) as usize) % 3).collect();
    let mut rng = StdRng::seed_from_u64(seed);
    let start = Instant::now();
    let a = PublicPowers::insecure_test_setup(64, &mut rng)?;
    let b = PublicPowers::insecure_test_setup(64, &mut rng)?;
    let powers_ns = ns(start);
    let mut parameters = Vec::new();
    let mut setup = Vec::new();
    for &scheme in &order {
        let start = Instant::now();
        let mut p = if scheme == 1 {
            GeneralParameters::from_shared_powers_compact(&WIDTHS, &a, &b)?
        } else {
            GeneralParameters::from_shared_powers(&WIDTHS, &a, &b)?
        };
        if scheme == 2 {
            p.precompute_opening_updates();
        }
        let derivation_ns = ns(start);
        let quotient_points = if scheme == 1 { 192 } else { 2274 };
        let ordinary_points = if scheme == 2 { 4448 } else { 0 };
        assert_eq!(p.quotient_table_points(), quotient_points);
        assert_eq!(p.opening_update_table_points(), ordinary_points);
        setup.push(json!({"scheme":NAMES[scheme],"derivation_ns":derivation_ns,"prefix_table_points":quotient_points,"ordinary_update_table_points":ordinary_points}));
        parameters.push(p);
    }
    drop(a);
    drop(b);
    let mut reference: Option<(Vec<Hash>, Vec<String>)> = None;
    let mut runs = Vec::new();
    for (&scheme, p) in order.iter().zip(&parameters) {
        let run = measure(p, scheme, n, seed)?;
        if let Some((roots, proofs)) = &reference {
            assert_eq!(&run.roots, roots);
            assert_eq!(&run.proofs, proofs);
        } else {
            reference = Some((run.roots, run.proofs));
        }
        runs.push(run.output);
    }
    println!("{}",serde_json::to_string_pretty(&json!({"seed":seed,"records":n,"capacity":524288,"widths":WIDTHS,"order":order,"public_powers_ns":powers_ns,"power_input_payload_bytes":2*65*(48+96),"setup":setup,"runs":runs,"equal_checkpoints_per_comparison":n,"equal_proofs_per_comparison":40,"comparisons":2,"all_verifications_accepted":true,"production_setup":false,"sota_claim":false})).unwrap());
    Ok(())
}
