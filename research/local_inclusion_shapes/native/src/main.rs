use ats_compact_radix_experiment::{Belt, CanonicalVerifier, DigestProof, InclusionProof, Program, Summary, Verifier};
use ats_local_inclusion_experiment::{DirectVerifier, Topology, path};
use serde_json::{Value,json};
use std::{hint::black_box,sync::Arc,time::Instant};

struct Query {
    cp: Summary,
    index: u64,
    record: Vec<u8>,
    sized: InclusionProof,
    canonical: DigestProof,
}
fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13; *state ^= *state >> 7; *state ^= *state << 17; *state
}
fn queries(log: &Belt<2>, seed: u64, record_bytes: usize, mode: &str) -> Vec<Query> {
    let archive = log.archive();
    let n = archive.len();
    let mut rng = seed;
    (0..256).map(|_| {
        let end = if mode == "historical_uniform" { 1+random(&mut rng)%n } else { n };
        let index = match mode {
            "first" => 0, "last" => end-1,
            "recency_2" => end-2.min(end), "recency_16" => end-16.min(end),
            "recency_256" => end-256.min(end), _ => random(&mut rng)%end,
        };
        let mut record = vec![0u8;record_bytes]; record[..8].copy_from_slice(&index.to_be_bytes());
        let sized = archive.inclusion(end,index).unwrap();
        let canonical = DigestProof { hashes: sized.steps.iter().flat_map(|s| s.siblings.iter().map(|v| v.digest)).collect() };
        Query { cp: archive.checkpoint(end).unwrap(), index, record, sized, canonical }
    }).collect()
}
fn measure(log: &Belt<2>, program: Arc<Program>, topology: Topology, context: [u8;32], seed: u64, record_bytes: usize, mode: &str) -> Value {
    let queries = queries(log,seed,record_bytes,mode);
    let sized = Verifier::new(context);
    let canonical = CanonicalVerifier::<2>::new(context,program);
    let direct = DirectVerifier::new(context,topology);
    let mut verification = [0f64;3];
    let mut order = Vec::new();
    // Rotate order across seeds. All methods consume the same records, public
    // checkpoints and digest values; the two canonical methods share a slice.
    for offset in 0..3 {
        let method = (seed as usize+offset)%3;
        order.push(method);
        let begin = Instant::now();
        for _ in 0..8 {
            for q in &queries {
                match method {
                    0 => sized.inclusion(black_box(q.cp),black_box(q.index),black_box(&q.record),black_box(&q.sized)).unwrap(),
                    1 => canonical.inclusion(black_box(q.cp),black_box(q.index),black_box(&q.record),black_box(&q.canonical)).unwrap(),
                    2 => direct.inclusion(black_box(q.cp),black_box(q.index),black_box(&q.record),black_box(&q.canonical)).unwrap(),
                    _ => unreachable!(),
                }
            }
        }
        verification[method] = begin.elapsed().as_nanos() as f64/(queries.len()*8) as f64;
    }
    let begin = Instant::now();
    for _ in 0..8 {
        for q in &queries { black_box(path(black_box(q.cp.size),black_box(q.index),topology).unwrap()); }
    }
    let shape = begin.elapsed().as_nanos() as f64/(queries.len()*8) as f64;
    let stats: Vec<_> = queries.iter().map(|q| path(q.cp.size,q.index,topology).unwrap().1).collect();
    json!({"mode":mode,"samples":queries.len(),"verification_repetitions":8,"method_order":order,
        "mean_sized_bytes":queries.iter().map(|q| q.sized.logical_bytes()).sum::<usize>() as f64/queries.len() as f64,
        "mean_canonical_bytes":queries.iter().map(|q| q.canonical.logical_bytes()).sum::<usize>() as f64/queries.len() as f64,
        "mean_siblings":queries.iter().map(|q| q.canonical.hashes.len()).sum::<usize>() as f64/queries.len() as f64,
        "sized_verification_ns":verification[0],"reconstructed_canonical_verification_ns":verification[1],
        "direct_canonical_verification_ns":verification[2],"direct_shape_ns":shape,
        "mean_peak_lookups":stats.iter().map(|s| s.peak_lookups).sum::<usize>() as f64/stats.len() as f64,
        "max_near_boundary_probes":stats.iter().map(|s| s.near_boundary_probes).max().unwrap(),
        "max_far_selections":stats.iter().map(|s| s.far_selections).max().unwrap(),
        "max_selection_probes":stats.iter().map(|s| s.selection_probes).max().unwrap()})
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let profile = args.get(1).expect("profile: flat, nested0, nested8");
    let n: u64 = args.get(2).expect("source length").parse().unwrap();
    let seed: u64 = args.get(3).expect("seed").parse().unwrap();
    let record_bytes = args.get(4).map_or(8,|s| s.parse::<usize>().unwrap());
    assert!(n > 1024 && seed > 0 && record_bytes >= 8);
    let topology = match profile.as_str() {
        "flat" => Topology::Flat,
        "nested0" => Topology::Nested { flat_limit: 0 },
        "nested8" => Topology::Nested { flat_limit: 8 },
        _ => panic!("unknown topology"),
    };
    let begin = Instant::now();
    let program = Arc::new(match topology {
        Topology::Flat => Program::flat(128),
        Topology::Nested { flat_limit } => Program::with_flat_prefix(128,flat_limit as usize),
    });
    let setup_ns = begin.elapsed().as_nanos();
    let context = [203;32];
    let mut log = Belt::<2>::new(context,program.clone());
    let mut record = vec![0u8;record_bytes];
    let begin = Instant::now();
    for i in 0..n {
        record[..8].copy_from_slice(&i.to_be_bytes()); log.append(black_box(&record)).unwrap();
    }
    let append_ns = begin.elapsed().as_nanos() as f64/n as f64;
    let rows: Vec<_> = ["first","uniform","historical_uniform","last","recency_2","recency_16","recency_256"]
        .into_iter().map(|mode| measure(&log,program.clone(),topology,context,seed,record_bytes,mode)).collect();
    println!("{}",json!({"profile":profile,"n":n,"seed":seed,"record_bytes":record_bytes,
        "source_append_ns_per_record":append_ns,"source_payload_bytes":log.archive().retained_payload_bytes(),
        "public_program_setup_ns":setup_ns,"reconstructed_client_program_bytes":program.allocated_bytes(),
        "direct_client_program_bytes":0,"queries":rows}));
}
