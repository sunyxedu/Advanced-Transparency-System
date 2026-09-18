use ats_binary_mmb_reference as prior;
use ats_compact_radix_experiment::{CompactArchive as Archive, Belt, CanonicalVerifier, DigestProof, ConsistencyProof, InclusionProof, Program, Summary, Verifier};
use serde_json::{Value, json};
use std::{hint::black_box, sync::Arc, time::Instant};

trait Queries {
    type Root: Copy;
    type Inclusion;
    type Consistency;
    type Verifier;
    fn len(&self) -> u64;
    fn checkpoint(&self, size: u64) -> Self::Root;
    fn inclusion(&self, size: u64, index: u64) -> Self::Inclusion;
    fn consistency(&self, old: u64, new: u64) -> Self::Consistency;
    fn verifier(&self, context: [u8; 32]) -> Self::Verifier;
    fn verify_inclusion(v: &Self::Verifier, root: Self::Root, index: u64, record: &[u8], p: &Self::Inclusion);
    fn verify_consistency(v: &Self::Verifier, old: Self::Root, new: Self::Root, p: &Self::Consistency);
    fn inclusion_stats(p: &Self::Inclusion) -> (usize, usize, usize);
    fn consistency_stats(p: &Self::Consistency) -> (usize, usize, usize);
}
impl<const B: usize> Queries for Archive<B> {
    type Root = Summary;
    type Inclusion = InclusionProof;
    type Consistency = ConsistencyProof;
    type Verifier = Verifier;
    fn len(&self) -> u64 { self.len() }
    fn checkpoint(&self, n: u64) -> Summary { self.checkpoint(n).unwrap() }
    fn inclusion(&self, n: u64, i: u64) -> InclusionProof { self.inclusion(n,i).unwrap() }
    fn consistency(&self, m: u64, n: u64) -> ConsistencyProof { self.consistency(m,n).unwrap() }
    fn verifier(&self, c: [u8;32]) -> Verifier { Verifier::new(c) }
    fn verify_inclusion(v: &Verifier, root: Summary, i: u64, r: &[u8], p: &InclusionProof) {
        v.inclusion(root,i,r,p).unwrap();
    }
    fn verify_consistency(v: &Verifier, old: Summary, new: Summary, p: &ConsistencyProof) {
        v.consistency(old,new,p).unwrap();
    }
    fn inclusion_stats(p: &InclusionProof) -> (usize,usize,usize) {
        (p.siblings(),p.steps.len(),p.logical_bytes())
    }
    fn consistency_stats(p: &ConsistencyProof) -> (usize,usize,usize) {
        (p.cut.len(),p.generation_node_visits(),p.logical_bytes())
    }
}
impl Queries for prior::Belt<prior::Sha384> {
    type Root = prior::Summary<prior::Sha384>;
    type Inclusion = prior::InclusionProof<prior::Sha384>;
    type Consistency = prior::ConsistencyProof<prior::Sha384>;
    type Verifier = prior::Verifier<prior::Sha384>;
    fn len(&self) -> u64 { self.len() }
    fn checkpoint(&self, n: u64) -> Self::Root { self.checkpoint(n).unwrap() }
    fn inclusion(&self, n: u64, i: u64) -> Self::Inclusion { self.inclusion(n,i).unwrap() }
    fn consistency(&self, m: u64, n: u64) -> Self::Consistency { self.consistency(m,n).unwrap() }
    fn verifier(&self, c: [u8;32]) -> Self::Verifier { prior::Verifier::new(c) }
    fn verify_inclusion(v: &Self::Verifier, root: Self::Root, i: u64, r: &[u8], p: &Self::Inclusion) {
        v.inclusion(root,i,r,p).unwrap();
    }
    fn verify_consistency(v: &Self::Verifier, old: Self::Root, new: Self::Root, p: &Self::Consistency) {
        v.consistency(old,new,p).unwrap();
    }
    fn inclusion_stats(p: &Self::Inclusion) -> (usize,usize,usize) {
        (p.siblings.len(),p.siblings.len(),p.logical_bytes())
    }
    fn consistency_stats(p: &Self::Consistency) -> (usize,usize,usize) {
        (p.cut.len(),p.generation_node_visits(),p.logical_bytes())
    }
}

struct Canonical<'a, const B: usize> { log: &'a Archive<B>, program: Arc<Program> }
impl<const B: usize> Queries for Canonical<'_, B> {
    type Root = Summary;
    type Inclusion = DigestProof;
    type Consistency = DigestProof;
    type Verifier = CanonicalVerifier<B>;
    fn len(&self) -> u64 { self.log.len() }
    fn checkpoint(&self, n: u64) -> Summary { self.log.checkpoint(n).unwrap() }
    fn inclusion(&self, n: u64, i: u64) -> DigestProof { self.log.canonical_inclusion(n,i).unwrap() }
    fn consistency(&self, m: u64, n: u64) -> DigestProof { self.log.canonical_consistency(m,n).unwrap() }
    fn verifier(&self, c: [u8;32]) -> Self::Verifier { CanonicalVerifier::new(c,self.program.clone()) }
    fn verify_inclusion(v: &Self::Verifier, root: Summary, i: u64, r: &[u8], p: &DigestProof) {
        v.inclusion(root,i,r,p).unwrap();
    }
    fn verify_consistency(v: &Self::Verifier, old: Summary, new: Summary, p: &DigestProof) {
        v.consistency(old,new,p).unwrap();
    }
    fn inclusion_stats(p: &DigestProof) -> (usize,usize,usize) {
        (p.hashes.len(),0,p.logical_bytes())
    }
    fn consistency_stats(p: &DigestProof) -> (usize,usize,usize) {
        (p.hashes.len(),0,p.logical_bytes())
    }
}
fn root_lookup<A: Queries>(a: &A, seed: u64) -> Value {
    let mut rng = seed;
    let sizes: Vec<_> = (0..256).map(|_| 1+random(&mut rng)%a.len()).collect();
    let begin = Instant::now();
    for &n in &sizes { black_box(a.checkpoint(black_box(n))); }
    let historical = begin.elapsed().as_nanos() as f64/sizes.len() as f64;
    let begin = Instant::now();
    for _ in 0..8192 { black_box(a.checkpoint(black_box(a.len()))); }
    let current = begin.elapsed().as_nanos() as f64/8192.0;
    json!({"historical_ns_per_root":historical,"current_ns_per_root":current})
}

fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13; *state ^= *state >> 7; *state ^= *state << 17; *state
}
fn inclusion<A: Queries>(a: &A, context: [u8;32], seed: u64, record_bytes: usize, mode: &str) -> Value {
    let n = a.len();
    let mut rng = seed;
    let queries: Vec<_> = (0..256).map(|_| {
        let end = if mode == "historical_uniform" { 1+random(&mut rng)%n } else { n };
        let index = match mode {
            "first" => 0, "last" => end-1, "recency_256" => end-256.min(end),
            _ => random(&mut rng)%end,
        };
        let mut record = vec![0u8; record_bytes];
        record[..8].copy_from_slice(&index.to_be_bytes());
        (end,a.checkpoint(end),index,record)
    }).collect();
    let begin = Instant::now();
    let proofs: Vec<_> = queries.iter().map(|(end,_,i,_)| a.inclusion(*end,*i)).collect();
    let generation = begin.elapsed().as_nanos() as f64 / queries.len() as f64;
    let verifier = a.verifier(context);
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
        "max_siblings":stats.iter().map(|x| x.0).max().unwrap(),
        "mean_logical_bytes":stats.iter().map(|x| x.2).sum::<usize>() as f64/stats.len() as f64,
        "generation_ns_per_query":generation,"verification_ns_per_query":verification})
}
fn consistency<A: Queries>(a: &A, context: [u8;32], seed: u64, delta: u64) -> Value {
    let n = a.len();
    let mut rng = seed;
    let queries: Vec<_> = (0..256).map(|_| {
        let end = delta+1+random(&mut rng)%(n-delta);
        (end-delta,end,a.checkpoint(end-delta),a.checkpoint(end))
    }).collect();
    let begin = Instant::now();
    let proofs: Vec<_> = queries.iter().map(|(m,n,_,_)| a.consistency(*m,*n)).collect();
    let generation = begin.elapsed().as_nanos() as f64 / queries.len() as f64;
    let verifier = a.verifier(context);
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
        "mean_generation_node_visits":stats.iter().map(|x| x.1).sum::<usize>() as f64/stats.len() as f64,
        "mean_logical_bytes":stats.iter().map(|x| x.2).sum::<usize>() as f64/stats.len() as f64,
        "generation_ns_per_query":generation,"verification_ns_per_query":verification})
}
fn queries<A: Queries>(a: &A, context: [u8;32], seed: u64, record_bytes: usize, format: &str) -> Vec<Value> {
    let mut rows = Vec::new();
    for mode in ["first","uniform","historical_uniform","last","recency_256"] {
        rows.push(inclusion(a,context,seed,record_bytes,mode));
    }
    for delta in [1,16,1024,a.len()/2] { rows.push(consistency(a,context,seed,delta)); }
    for row in &mut rows {
        row["format"] = json!(format);
        if format == "canonical" {
            row.as_object_mut().unwrap().remove("mean_branches");
            row.as_object_mut().unwrap().remove("mean_generation_node_visits");
        }
    }
    rows
}

fn candidate<const B: usize>(mode: &str, n: u64, seed: u64, record_bytes: usize) -> Value {
    let context = [203;32];
    let begin = Instant::now();
    let program = Arc::new(if mode == "flat" { Program::flat(128) } else { Program::with_flat_prefix(128,8) });
    let setup_ns = begin.elapsed().as_nanos();
    let mut log = Belt::<B>::new(context,program.clone());
    let mut record = vec![0;record_bytes];
    let begin = Instant::now();
    for i in 0..n {
        record[..8].copy_from_slice(&i.to_be_bytes()); log.append(black_box(&record)).unwrap();
    }
    let elapsed = begin.elapsed().as_nanos();
    let a = log.archive();
    let canonical = Canonical { log: a, program: program.clone() };
    let mut query_rows = queries(a,context,seed,record_bytes,"sized");
    query_rows.extend(queries(&canonical,context,seed,record_bytes,"canonical"));
    json!({"radix":B,"mode":mode,"n":n,"seed":seed,"record_bytes":record_bytes,
        "append_ns_per_record":elapsed as f64/n as f64,"internal_hashes":a.internal_hashes(),
        "max_append_hashes":log.max_append_hashes(),"retained_hashes":a.retained_hashes(),"node_bytes":48,
        "retained_payload_bytes":a.retained_payload_bytes(),"allocated_bytes":log.allocated_bytes(),
        "manager_allocated_bytes":log.manager_allocated_bytes(),"stack_ops":log.stack_ops(),
        "max_stack_ops":log.max_stack_ops(),"public_program_setup_ns":setup_ns,
        "public_program_allocated_bytes":program.allocated_bytes(),"program_max_joins":program.max_joins(),
        "root_lookup":root_lookup(a,seed),"queries":query_rows})
}
fn baseline(n: u64, seed: u64, record_bytes: usize) -> Value {
    let context = [203;32];
    let mut log = prior::Belt::<prior::Sha384>::new(context);
    let mut record = vec![0;record_bytes];
    let begin = Instant::now();
    for i in 0..n {
        record[..8].copy_from_slice(&i.to_be_bytes()); log.append(black_box(&record)).unwrap();
    }
    let elapsed = begin.elapsed().as_nanos();
    json!({"radix":2,"mode":"mmb_reference","n":n,"seed":seed,"record_bytes":record_bytes,
        "append_ns_per_record":elapsed as f64/n as f64,"internal_hashes":log.internal_hashes(),
        "max_append_hashes":log.max_append_hashes(),"nodes":log.node_count(),
        "retained_payload_bytes":log.retained_payload_bytes(),"allocated_bytes":log.allocated_bytes(),
        "manager_allocated_bytes":log.manager_allocated_bytes(),
        "root_lookup":root_lookup(&log,seed),"queries":queries(&log,context,seed,record_bytes,"sized")})
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let scheme = args.get(1).expect("scheme: mmb, binary_flat, binary_nested, ternary_flat, ternary_nested");
    let n: u64 = args.get(2).expect("source length").parse().unwrap();
    let seed: u64 = args.get(3).expect("query seed").parse().unwrap();
    let record_bytes: usize = args.get(4).map_or(8,|s| s.parse().unwrap());
    assert!(n > 1024 && seed > 0 && record_bytes >= 8);
    let mut row = match scheme.as_str() {
        "mmb" => baseline(n,seed,record_bytes),
        "binary_flat" => candidate::<2>("flat",n,seed,record_bytes),
        "binary_nested" => candidate::<2>("nested",n,seed,record_bytes),
        "ternary_flat" => candidate::<3>("flat",n,seed,record_bytes),
        "ternary_nested" => candidate::<3>("nested",n,seed,record_bytes),
        _ => panic!("unknown scheme"),
    };
    row["scheme"] = json!(scheme);
    row["storage"] = json!(if scheme == "mmb" { "materialized_reference" } else { "compact" });
    println!("{row}");
}
