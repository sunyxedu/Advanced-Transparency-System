//! Whole-forest maintenance experiment with arbitrary historical query fixtures.
#[path = "support/belt.rs"]
mod belt;
#[path = "support/belt_proofs.rs"]
mod belt_proofs;

use ark_serialize::CanonicalSerialize;
use ats::{
    algebraic::{
        forest::{Checkpoint, ConsistencyProof, ForestLog, ForestVerifier, InclusionProof},
        general_log::GeneralParameters,
        prefix::PrefixProof,
        setup::PublicPowers,
    },
    hash::Hash,
    log,
};
use rand::{
    SeedableRng,
    rngs::{OsRng, StdRng},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};

const WIDTHS: [usize; 8] = [2, 2, 2, 2, 4, 8, 16, 64];

fn ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}
fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn point(out: &mut Vec<u8>, value: &impl CanonicalSerialize) {
    value.serialize_compressed(out).expect("Vec serialization");
}
fn count(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u64).to_le_bytes());
}
fn optional_hash(out: &mut Vec<u8>, value: Option<Hash>) {
    out.push(u8::from(value.is_some()));
    if let Some(hash) = value {
        out.extend_from_slice(&hash);
    }
}
fn checkpoint_bytes(out: &mut Vec<u8>, cp: &Checkpoint) {
    out.extend_from_slice(&cp.size.to_le_bytes());
    out.extend_from_slice(&cp.root);
    out.extend_from_slice(&cp.context);
}

// An exact comparison encoding for this harness, not a new public wire format.
fn inclusion_bytes(cp: &Checkpoint, index: u64, proof: &InclusionProof) -> Vec<u8> {
    let mut out = Vec::new();
    checkpoint_bytes(&mut out, cp);
    out.extend_from_slice(&index.to_le_bytes());
    point(&mut out, &proof.frontier.commitment);
    optional_hash(&mut out, proof.frontier.higher);
    count(&mut out, proof.frontier.lower.len());
    for hash in &proof.frontier.lower {
        out.extend_from_slice(hash);
    }
    count(&mut out, proof.steps.len());
    for step in &proof.steps {
        out.push(u8::from(step.child.is_some()));
        if let Some(child) = step.child {
            point(&mut out, &child);
        }
        point(&mut out, &step.opening.witness);
    }
    out
}

fn consistency_bytes(old: &Checkpoint, new: &Checkpoint, proof: &ConsistencyProof) -> Vec<u8> {
    let mut out = Vec::new();
    checkpoint_bytes(&mut out, old);
    checkpoint_bytes(&mut out, new);
    optional_hash(&mut out, proof.higher);
    for frontier in [&proof.old_frontier, &proof.new_frontier] {
        count(&mut out, frontier.len());
        for p in frontier {
            point(&mut out, p);
        }
    }
    count(&mut out, proof.steps.len());
    for step in &proof.steps {
        match &step.prefix {
            PrefixProof::Empty => out.push(0),
            PrefixProof::Equal => out.push(1),
            PrefixProof::Proper(p) => {
                out.push(2);
                point(&mut out, &p.quotient);
                point(&mut out, &p.divisor);
                point(&mut out, &p.authentication.witness);
            }
        }
        out.push(u8::from(step.boundary.is_some()));
        if let Some(boundary) = &step.boundary {
            point(&mut out, &boundary.child);
            point(&mut out, &boundary.opening.witness);
        }
    }
    out
}

fn inclusion_cases(now: u64) -> [(u64, u64); 5] {
    [
        (now, 0),
        (now, now / 2),
        (now, now - 1),
        (now / 3, 0),
        (now / 3, now / 3 - 1),
    ]
}
fn consistency_cases(now: u64) -> [(u64, u64); 3] {
    [(now - 1, now), (now / 3, now), (now / 4, now / 2)]
}

struct ForestRun {
    output: Value,
    roots: Vec<Hash>,
    signatures: Vec<Vec<u8>>,
}

fn forest(p: &GeneralParameters, n: u64, deferred: bool, stops: &[u64]) -> ats::Result<ForestRun> {
    let start = Instant::now();
    let mut tree = if deferred {
        ForestLog::new_deferred(p)
    } else {
        ForestLog::new(p)
    };
    let initialize_ns = ns(start);
    let verifier = ForestVerifier::new(p);
    let mut roots = Vec::new();
    let mut samples = Vec::new();
    let mut queries = Vec::new();
    let mut signatures = Vec::new();
    let mut snapshots = Vec::new();
    let mut max_jobs = 0;
    let mut max_columns = 0;
    for i in 0..n {
        let record = i.to_be_bytes();
        let start = Instant::now();
        tree.append(black_box(&record))?;
        let cp = black_box(tree.checkpoint());
        samples.push(ns(start));
        roots.push(cp.root);
        let status = tree.witness_maintenance();
        max_jobs = max_jobs.max(status.pending_jobs);
        max_columns = max_columns.max(status.columns_last_append);
        if !stops.contains(&(i + 1)) {
            continue;
        }
        snapshots.push(json!({"size":i+1,"cached_group_points":tree.retained_group_elements(),"allocated_nodes":tree.allocated_nodes(),"pending_jobs":status.pending_jobs,"pending_columns":status.pending_columns}));
        for (size, index) in inclusion_cases(i + 1) {
            let start = Instant::now();
            let cp = tree.checkpoint_at(black_box(size))?;
            let proof = black_box(tree.prove_inclusion(black_box(index), size)?);
            let query_ns = ns(start);
            assert_eq!(cp.root, roots[size as usize - 1]);
            let start = Instant::now();
            verifier.verify_inclusion_batched(
                &cp,
                index,
                &index.to_be_bytes(),
                &proof,
                &mut OsRng,
            )?;
            let verify_ns = ns(start);
            let encoded = inclusion_bytes(&cp, index, &proof);
            queries.push(json!({"at_size":i+1,"kind":"inclusion","size":size,"index":index,"query_ns":query_ns,"verify_ns":verify_ns,"logical_proof_bytes":proof.logical_bytes(),"comparison_sha256":digest(&encoded)}));
            signatures.push(encoded);
        }
        for (old, new) in consistency_cases(i + 1) {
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
            let encoded = consistency_bytes(&a, &b, &proof);
            queries.push(json!({"at_size":i+1,"kind":"consistency","old":old,"new":new,"query_ns":query_ns,"verify_ns":verify_ns,"logical_proof_bytes":proof.logical_bytes(),"comparison_sha256":digest(&encoded)}));
            signatures.push(encoded);
        }
        assert_eq!(
            status,
            tree.witness_maintenance(),
            "queries changed maintenance state"
        );
    }
    let status = tree.witness_maintenance();
    let released: u128 = tree
        .freeze_events()
        .iter()
        .zip(WIDTHS)
        .map(|(events, b)| u128::from(*events) * b as u128)
        .sum();
    if deferred {
        assert_eq!(
            released,
            status.columns_serviced + status.pending_columns as u128
        );
        assert!(max_jobs <= p.height());
        assert!(max_columns < p.height() + 2);
    }
    Ok(ForestRun {
        output: json!({"scheme":if deferred {"forest_deferred"} else {"forest_eager"},"initialize_ns":initialize_ns,"append_with_root_ns":samples,"queries":queries,"snapshots":snapshots,"final_cached_group_points":tree.retained_group_elements(),"allocated_nodes":tree.allocated_nodes(),"freeze_events":tree.freeze_events(),"pending_jobs":status.pending_jobs,"pending_columns":status.pending_columns,"columns_serviced":status.columns_serviced,"max_active_jobs":max_jobs,"max_columns_per_append":max_columns,"raw_record_payload_bytes":8*n}),
        roots,
        signatures,
    })
}

macro_rules! hash_run {
    ($n:expr, $stops:expr, $tree:expr, $scheme:expr, $current:expr, $verify_i:path, $verify_c:path, $proof_c_bytes:expr, $extra:expr) => {{
        let mut tree = $tree;
        let mut records = Vec::new();
        let mut samples = Vec::new();
        let mut queries = Vec::new();
        for i in 0..$n {
            let record = i.to_be_bytes();
            let start = Instant::now();
            tree.append(black_box(&record))?;
            black_box(($current)(&tree));
            records.push(record.to_vec());
            samples.push(ns(start));
            if !$stops.contains(&(i+1)) { continue; }
            for (size,index) in inclusion_cases(i+1) {
                let start = Instant::now();
                let cp = tree.checkpoint_at(black_box(size))?;
                let proof = black_box(tree.prove_inclusion(black_box(index),size)?);
                let query_ns=ns(start);
                let start=Instant::now();
                $verify_i(&cp,index,&records[index as usize],&proof)?;
                let verify_ns=ns(start);
                queries.push(json!({"at_size":i+1,"kind":"inclusion","size":size,"index":index,"query_ns":query_ns,"verify_ns":verify_ns,"logical_proof_bytes":32*proof.siblings.len()}));
            }
            for (old,new) in consistency_cases(i+1) {
                let start=Instant::now();
                let a=tree.checkpoint_at(black_box(old))?;
                let b=tree.checkpoint_at(black_box(new))?;
                let proof=black_box(tree.prove_consistency(old,new)?);
                let query_ns=ns(start);
                let start=Instant::now();
                $verify_c(&a,&b,&proof)?;
                let verify_ns=ns(start);
                queries.push(json!({"at_size":i+1,"kind":"consistency","old":old,"new":new,"query_ns":query_ns,"verify_ns":verify_ns,"logical_proof_bytes":($proof_c_bytes)(&proof)}));
            }
        }
        json!({"scheme":$scheme,"append_with_root_ns":samples,"queries":queries,"state":($extra)(&tree),"raw_record_payload_bytes":8*$n,"record_vector_capacity":records.capacity()})
    }};
}

fn main() -> ats::Result<()> {
    let seed: u64 = std::env::args()
        .nth(1)
        .expect("public seed")
        .parse()
        .expect("u64 seed");
    let n: u64 = std::env::args()
        .nth(2)
        .map_or(Ok(16384), |s| s.parse())
        .expect("record count");
    assert!((16..=524288).contains(&n));
    let stops = [n / 2 - 1, n / 2, n / 2 + 1, n - 1, n];
    let mut rng = StdRng::seed_from_u64(seed);
    let start = Instant::now();
    let a = PublicPowers::insecure_test_setup(64, &mut rng)?;
    let b = PublicPowers::insecure_test_setup(64, &mut rng)?;
    let a = PublicPowers::from_points(a.g1_powers().to_vec(), a.g2_powers().to_vec())?;
    let b = PublicPowers::from_points(b.g1_powers().to_vec(), b.g2_powers().to_vec())?;
    let mut p = GeneralParameters::from_shared_powers(&WIDTHS, &a, &b)?;
    p.precompute_opening_updates();
    let setup_ns = ns(start);
    let order = if seed % 2 == 0 {
        [0, 1, 2, 3]
    } else {
        [3, 2, 1, 0]
    };
    let mut outputs = Vec::new();
    let mut reference: Option<(Vec<Hash>, Vec<Vec<u8>>)> = None;
    for scheme in order {
        let output = match scheme {
            0 | 1 => {
                let run = forest(&p, n, scheme == 1, &stops)?;
                let output = run.output;
                if let Some((roots, signatures)) = &reference {
                    assert_eq!(&run.roots, roots);
                    assert_eq!(&run.signatures, signatures);
                } else {
                    reference = Some((run.roots, run.signatures));
                }
                output
            }
            2 => hash_run!(
                n,
                stops,
                log::Log::new(),
                "cached_rfc_hash_tree",
                |t: &log::Log| t.checkpoint(),
                log::verify_inclusion,
                log::verify_consistency,
                |p: &log::ConsistencyProof| 32 * (p.old_frontier.len() + p.suffix.len()),
                |t: &log::Log| json!({"cached_hashes":t.stored_hashes()})
            ),
            _ => hash_run!(
                n,
                stops,
                belt::Belt::default(),
                "published_belt",
                |t: &belt::Belt| t.root(),
                belt_proofs::verify_inclusion,
                belt_proofs::verify_consistency,
                |p: &belt_proofs::ConsistencyProof| 32 * p.nodes.len(),
                |t: &belt::Belt| json!({"size":t.len(),"cached_hashes":t.archived_hashes(),"archive_allocated_bytes":t.archive_allocated_bytes(),"manager_allocated_bytes":t.manager_allocated_bytes(),"peak_count":t.peak_count(),"range_count":t.range_count(),"internal_hashes":t.internal_hashes(),"max_append_hashes":t.max_append_hashes()})
            ),
        };
        outputs.push(output);
    }
    println!("{}",serde_json::to_string_pretty(&json!({"seed":seed,"records":n,"capacity":p.capacity(),"widths":WIDTHS,"query_stops":stops,"setup_ns":setup_ns,"shared_quotient_table_points":p.quotient_table_points(),"public_opening_update_points":p.opening_update_table_points(),"power_input_payload_bytes":2*(64+1)*(48+96),"equal_checkpoints":n,"equal_forest_proofs":40,"all_verifications_accepted":true,"proof_comparison_encoding_is_wire_format":false,"production_setup":false,"sota_claim":false,"runs":outputs})).unwrap());
    Ok(())
}
