use ats_guided_prefix_experiment::{Archive, Belt, Mode, ConsistencyProof, InclusionProof, Summary, Verifier};
use serde_json::{Value, json};
use std::{hint::black_box, time::Instant};

trait Queries {
    type Root: Copy;
    type Inclusion;
    type Consistency;
    type Verifier;
    fn len(&self) -> u64;
    fn checkpoint(&self, size: u64) -> Self::Root;
    fn inclusion(&self, size: u64, index: u64) -> Self::Inclusion;
    fn consistency(&self, old: u64, new: u64) -> Self::Consistency;
    fn verifier(&self) -> Self::Verifier;
    fn verify_inclusion(v: &Self::Verifier, root: Self::Root, index: u64, record: &[u8], p: &Self::Inclusion);
    fn verify_consistency(v: &Self::Verifier, old: Self::Root, new: Self::Root, p: &Self::Consistency);
    fn inclusion_stats(p: &Self::Inclusion) -> (usize, usize, usize, usize);
    fn consistency_stats(p: &Self::Consistency) -> (usize, usize, usize, usize);
}
impl Queries for Archive {
    type Root = Summary;
    type Inclusion = InclusionProof;
    type Consistency = ConsistencyProof;
    type Verifier = Verifier;
    fn len(&self) -> u64 { self.len() }
    fn checkpoint(&self, n: u64) -> Summary { self.checkpoint(n).unwrap() }
    fn inclusion(&self, n: u64, i: u64) -> InclusionProof { self.inclusion(n,i).unwrap() }
    fn consistency(&self, m: u64, n: u64) -> ConsistencyProof { self.consistency(m,n).unwrap() }
    fn verifier(&self) -> Verifier { self.verifier() }
    fn verify_inclusion(v: &Verifier, root: Summary, i: u64, r: &[u8], p: &InclusionProof) {
        v.inclusion(root,i,r,p).unwrap();
    }
    fn verify_consistency(v: &Verifier, old: Summary, new: Summary, p: &ConsistencyProof) {
        v.consistency(old,new,p).unwrap();
    }
    fn inclusion_stats(p: &InclusionProof) -> (usize,usize,usize,usize) {
        (p.siblings(),p.steps.len(),p.logical_bytes(),p.branch_blocks())
    }
    fn consistency_stats(p: &ConsistencyProof) -> (usize,usize,usize,usize) {
        (p.cut.len(),p.generation_node_visits(),p.logical_bytes(),p.closure_blocks())
    }
}
fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13; *state ^= *state >> 7; *state ^= *state << 17; *state
}
fn inclusion<A: Queries>(a: &A, seed: u64, record_bytes: usize, mode: &str) -> Value {
    let n = a.len();
    let mut rng = seed;
    let queries: Vec<_> = (0..256).map(|_| {
        let end = if mode == "historical_uniform" { 1+random(&mut rng)%n } else { n };
        let index = match mode {
            "first" => 0, "last" => end-1, "recency_2" => end-2.min(end),
            "recency_16" => end-16.min(end), "recency_256" => end-256.min(end),
            _ => random(&mut rng)%end,
        };
        let mut record = vec![0u8; record_bytes];
        record[..8].copy_from_slice(&index.to_be_bytes());
        (end,a.checkpoint(end),index,record)
    }).collect();
    let begin = Instant::now();
    let proofs: Vec<_> = queries.iter().map(|(end,_,i,_)| a.inclusion(*end,*i)).collect();
    let generation = begin.elapsed().as_nanos() as f64 / queries.len() as f64;
    let verifier = a.verifier();
    let begin = Instant::now();
    for _ in 0..8 {
        for ((_,cp,i,record),proof) in queries.iter().zip(&proofs) {
            A::verify_inclusion(&verifier,black_box(*cp),*i,black_box(record),black_box(proof));
        }
    }
    let verification = begin.elapsed().as_nanos() as f64 / (8*queries.len()) as f64;
    let stats: Vec<_> = proofs.iter().map(A::inclusion_stats).collect();
    json!({"query":"inclusion", "mode":mode, "samples":queries.len(),
        "mean_siblings":stats.iter().map(|x| x.0).sum::<usize>() as f64/stats.len() as f64,
        "mean_branches":stats.iter().map(|x| x.1).sum::<usize>() as f64/stats.len() as f64,
        "mean_branch_blocks":stats.iter().map(|x| x.3).sum::<usize>() as f64/stats.len() as f64,
        "leaf_blocks":Summary::leaf_compression_blocks(record_bytes),"wrapper_blocks":1,
        "max_siblings":stats.iter().map(|x| x.0).max().unwrap(),
        "mean_logical_bytes":stats.iter().map(|x| x.2).sum::<usize>() as f64/stats.len() as f64,
        "generation_ns_per_query":generation,"verification_ns_per_query":verification})
}
fn consistency<A: Queries>(a: &A, seed: u64, delta: u64) -> Value {
    let n = a.len();
    let mut rng = seed;
    let queries: Vec<_> = (0..256).map(|_| {
        let end = delta+1+random(&mut rng)%(n-delta);
        (end-delta,end,a.checkpoint(end-delta),a.checkpoint(end))
    }).collect();
    let begin = Instant::now();
    let proofs: Vec<_> = queries.iter().map(|(m,n,_,_)| a.consistency(*m,*n)).collect();
    let generation = begin.elapsed().as_nanos() as f64 / queries.len() as f64;
    let verifier = a.verifier();
    let begin = Instant::now();
    for _ in 0..8 {
        for ((_,_,old,new),proof) in queries.iter().zip(&proofs) {
            A::verify_consistency(&verifier,black_box(*old),black_box(*new),black_box(proof));
        }
    }
    let verification = begin.elapsed().as_nanos() as f64 / (8*queries.len()) as f64;
    let stats: Vec<_> = proofs.iter().map(A::consistency_stats).collect();
    json!({"query":"consistency", "delta":delta, "samples":queries.len(),
        "mean_cut":stats.iter().map(|x| x.0).sum::<usize>() as f64/stats.len() as f64,
        "max_cut":stats.iter().map(|x| x.0).max().unwrap(),
        "mean_closure_blocks":stats.iter().map(|x| x.3).sum::<usize>() as f64/stats.len() as f64,"wrapper_blocks":2,
        "mean_generation_node_visits":stats.iter().map(|x| x.1).sum::<usize>() as f64/stats.len() as f64,
        "mean_logical_bytes":stats.iter().map(|x| x.2).sum::<usize>() as f64/stats.len() as f64,
        "generation_ns_per_query":generation,"verification_ns_per_query":verification})
}
fn queries<A: Queries>(a: &A, seed: u64, record_bytes: usize) -> Vec<Value> {
    let mut rows = Vec::new();
    for mode in ["first","uniform","historical_uniform","last","recency_2","recency_16","recency_256"] {
        rows.push(inclusion(a,seed,record_bytes,mode));
    }
    for delta in [1,16,1024,a.len()/2] { rows.push(consistency(a,seed,delta)); }
    rows
}

fn checkpoint_cost<A: Queries>(a: &A, seed: u64) -> Value {
    let mut state = seed;
    let endpoints: Vec<_> = (0..256).map(|_| 1+random(&mut state)%a.len()).collect();
    let begin = Instant::now();
    for _ in 0..8 { for &n in &endpoints { black_box(a.checkpoint(black_box(n))); } }
    json!({"samples":endpoints.len(),"repetitions":8,
        "historical_checkpoint_ns_per_query":begin.elapsed().as_nanos() as f64/(8*endpoints.len()) as f64})
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let radix: usize = args.get(1).expect("lower radix").parse().unwrap();
    let levels: usize = args.get(2).expect("lower levels").parse().unwrap();
    let mode = [Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered].into_iter()
        .find(|m| m.name() == args[3]).expect("topology mode");
    let n: u64 = args.get(4).expect("source length").parse().unwrap();
    let seed: u64 = args.get(5).expect("query seed").parse().unwrap();
    let record_bytes: usize = args.get(6).map_or(8,|s| s.parse().unwrap());
    assert!(n > 1024 && seed > 0 && record_bytes >= 8);
    let context = [203;32];
    let begin = Instant::now();
    let mut log = Belt::new(context,radix,levels,mode);
    let setup_ns = begin.elapsed().as_nanos();
    let mut record = vec![0;record_bytes];
    let begin = Instant::now();
    for i in 0..n {
        record[..8].copy_from_slice(&i.to_be_bytes()); log.append(black_box(&record)).unwrap();
    }
    let elapsed = begin.elapsed().as_nanos();
    let a = log.archive();
    let row = json!({"low_radix":radix,"low_levels":levels,"mode":mode.name(),"n":n,"seed":seed,"record_bytes":record_bytes,
        "append_ns_per_record":elapsed as f64/n as f64,"internal_hashes":a.internal_hashes(),
        "branch_compression_blocks":a.internal_blocks(),"checkpoint_wrapper_blocks":n,
        "leaf_compression_blocks":n*Summary::leaf_compression_blocks(record_bytes) as u64,
        "max_append_branch_blocks":log.max_append_blocks(),
        "max_append_hashes":log.max_append_hashes(),"nodes":a.node_count(),"node_bytes":Archive::node_bytes(),
        "node_counts":a.node_counts(),"node_capacities":a.node_capacities(),
        "retained_payload_bytes":a.retained_payload_bytes(),"allocated_bytes":log.allocated_bytes(),
        "manager_allocated_bytes":log.manager_allocated_bytes(),"stack_ops":log.stack_ops(),
        "max_stack_ops":log.max_stack_ops(),"manager_and_program_setup_ns":setup_ns,
        "public_program_allocated_bytes":log.program_allocated_bytes(),"program_max_joins":log.program_max_joins(),
        "root_digest":a.root().digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "checkpoint_lookup":checkpoint_cost(a,seed),
        "queries":queries(a,seed,record_bytes)});
    println!("{row}");
}
