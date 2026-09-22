use ats_guided_prefix_experiment::{Archive, Belt, ConsistencyProof, GuidedProof, GuidedVerifier, Mode, Profile, Summary, guided_plan};
use serde_json::{Value,json};
use std::{hint::black_box,time::Instant};

fn random(state: &mut u64) -> u64 { *state^=*state<<13; *state^=*state>>7; *state^=*state<<17; *state }
fn mean(values: &[f64]) -> f64 { values.iter().sum::<f64>()/values.len() as f64 }
fn median(values: &[f64]) -> f64 {
    let mut sorted=values.to_vec(); sorted.sort_by(|a,b| a.total_cmp(b));
    if sorted.len()%2==0 { (sorted[sorted.len()/2-1]+sorted[sorted.len()/2])/2.0 } else { sorted[sorted.len()/2] }
}
fn history(a: &Archive,radix: usize,levels: usize,mode: Mode,seed: u64,delta: u64) -> Value {
    let mut rng=seed;
    let queries: Vec<_>=(0..256).map(|_| {
        let n=delta+1+random(&mut rng)%(a.len()-delta); let m=n-delta;
        (m,n,a.checkpoint(m).unwrap(),a.checkpoint(n).unwrap())
    }).collect();
    let generic=a.verifier(); let guided=GuidedVerifier::new([203;32],radix,levels,mode);
    let mut gp: Vec<GuidedProof>=Vec::new(); let mut bp: Vec<ConsistencyProof>=Vec::new();
    let mut bg=Vec::new(); let mut gg=Vec::new(); let mut bv=Vec::new(); let mut gv=Vec::new();
    let mut rounds=Vec::new();
    // Equal numbers of baseline-first and guided-first rounds, on identical
    // query batches. Allocation is timed; destruction is outside that window.
    for round in 0..4 {
        let first=((round+seed)%2) as usize;
        for algorithm in [first,1-first] {
            if algorithm==0 {
                let begin=Instant::now();
                let proofs=queries.iter().map(|&(m,n,_,_)| a.consistency(black_box(m),black_box(n)).unwrap()).collect::<Vec<_>>();
                bg.push(begin.elapsed().as_nanos() as f64/queries.len() as f64); bp=proofs;
            } else {
                let begin=Instant::now();
                let proofs=queries.iter().map(|&(m,n,_,_)| a.guided_consistency(black_box(m),black_box(n)).unwrap()).collect::<Vec<_>>();
                gg.push(begin.elapsed().as_nanos() as f64/queries.len() as f64); gp=proofs;
            }
        }
        for algorithm in [1-first,first] {
            let begin=Instant::now();
            if algorithm==0 {
                for _ in 0..8 { for ((_,_,old,new),p) in queries.iter().zip(&bp) {
                    generic.consistency(black_box(*old),black_box(*new),black_box(p)).unwrap();
                } }
                bv.push(begin.elapsed().as_nanos() as f64/(8*queries.len()) as f64);
            } else {
                for _ in 0..8 { for ((_,_,old,new),p) in queries.iter().zip(&gp) {
                    black_box(guided.consistency(black_box(*old),black_box(*new),black_box(p)).unwrap());
                } }
                gv.push(begin.elapsed().as_nanos() as f64/(8*queries.len()) as f64);
            }
        }
        rounds.push(json!({"round":round,"first_generated":if first==0 { "generic" } else { "guided" },
            "generic_generation_ns":bg.last(),"guided_generation_ns":gg.last(),
            "generic_verification_ns":bv.last(),"guided_verification_ns":gv.last()}));
    }
    let mut counts=Vec::new(); let mut old_bytes=Vec::new(); let mut new_bytes=Vec::new();
    let mut blocks=Vec::new(); let mut old_visits=Vec::new(); let mut splits=Vec::new();
    let mut flag_bits=Vec::new(); let mut metadata_nodes=Vec::new(); let mut metadata_selects=Vec::new(); let mut metadata_steps=Vec::new();
    let mut arena_bytes=Vec::new();
    for ((&(m,n,_,_),base),proof) in queries.iter().zip(&bp).zip(&gp) {
        assert_eq!(proof.digests,base.cut.iter().map(|x| x.digest).collect::<Vec<_>>());
        assert_eq!(proof.refinement_splits,base.refinement_splits);
        let (translated,work)=guided.translate(m,n,proof).unwrap();
        assert_eq!(translated.cut,base.cut); assert_eq!(translated.old,base.old); assert_eq!(translated.new,base.new);
        assert_eq!(work.flags_consumed,proof.flags_emitted);
        counts.push(base.cut.len() as f64); old_bytes.push(base.logical_bytes() as f64); new_bytes.push(proof.logical_bytes() as f64);
        blocks.push(base.closure_blocks() as f64); old_visits.push(base.generation_node_visits() as f64); splits.push(base.refinement_splits as f64);
        flag_bits.push(proof.flags_emitted as f64); metadata_nodes.push(work.nodes as f64);
        metadata_selects.push(work.selections as f64); metadata_steps.push(work.selection_steps as f64); arena_bytes.push(work.arena_capacity_bytes as f64);
    }
    let profile=Profile::new(radix,levels);
    let begin=Instant::now();
    for _ in 0..8 { for ((m,n,_,_),p) in queries.iter().zip(&gp) {
        black_box(guided_plan(*m,*n,&profile,mode,p.digests.len(),black_box(&p.flags)).unwrap());
    } }
    let planning_ns=begin.elapsed().as_nanos() as f64/(8*queries.len()) as f64;
    let wires: Vec<_>=gp.iter().map(|p| p.encode()).collect();
    let begin=Instant::now();
    for _ in 0..8 { for wire in &wires { black_box(GuidedProof::decode(black_box(wire),a.len() as usize).unwrap()); } }
    let decode_ns=begin.elapsed().as_nanos() as f64/(8*queries.len()) as f64;
    json!({"query":"consistency","delta":delta,"samples":queries.len(),"rounds":rounds,
        "mean_cut":mean(&counts),"max_cut":counts.iter().copied().fold(0.0,f64::max),"mean_closure_blocks":mean(&blocks),"wrapper_blocks":2,
        "mean_generation_node_visits":mean(&old_visits),"mean_logical_bytes":mean(&old_bytes),
        "generation_ns_per_query":median(&bg),"verification_ns_per_query":median(&bv),
        "guided":{"mean_logical_bytes":mean(&new_bytes),"generation_ns_per_query":median(&gg),"verification_ns_per_query":median(&gv),
            "mean_refinement_splits":mean(&splits),"mean_flag_bits":mean(&flag_bits),"program_generation_node_visits":0,
            "mean_metadata_nodes":mean(&metadata_nodes),"mean_range_selections":mean(&metadata_selects),"mean_selection_steps":mean(&metadata_steps),
            "mean_arena_capacity_bytes":mean(&arena_bytes),"planning_ns_per_query":planning_ns,"wire_decode_ns_per_query":decode_ns}})
}
fn checkpoint_cost(a: &Archive,seed: u64) -> f64 {
    let mut rng=seed; let ends: Vec<_>=(0..256).map(|_| 1+random(&mut rng)%a.len()).collect();
    let begin=Instant::now();
    for _ in 0..8 { for &n in &ends { black_box(a.checkpoint(black_box(n)).unwrap()); } }
    begin.elapsed().as_nanos() as f64/(8*ends.len()) as f64
}
fn main() {
    let args: Vec<_>=std::env::args().collect();
    let radix: usize=args[1].parse().unwrap(); let levels: usize=args[2].parse().unwrap();
    let mode=[Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered].into_iter().find(|m| m.name()==args[3]).unwrap();
    let n: u64=args[4].parse().unwrap(); let seed: u64=args[5].parse().unwrap();
    let record_bytes: usize=args.get(6).map_or(8,|x| x.parse().unwrap());
    assert!(n>1024 && seed>0 && record_bytes>=8);
    let begin=Instant::now(); let mut log=Belt::new([203;32],radix,levels,mode); let setup_ns=begin.elapsed().as_nanos();
    let mut record=vec![0;record_bytes]; let begin=Instant::now();
    for i in 0..n { record[..8].copy_from_slice(&i.to_be_bytes()); log.append(black_box(&record)).unwrap(); }
    let append_ns=begin.elapsed().as_nanos() as f64/n as f64; let a=log.archive();
    let row=json!({"low_radix":radix,"low_levels":levels,"mode":mode.name(),"n":n,"seed":seed,"record_bytes":record_bytes,
        "append_ns_per_record":append_ns,"internal_hashes":a.internal_hashes(),"branch_compression_blocks":a.internal_blocks(),
        "checkpoint_wrapper_blocks":n,"leaf_compression_blocks":n*Summary::leaf_compression_blocks(record_bytes) as u64,
        "max_append_branch_blocks":log.max_append_blocks(),"max_append_hashes":log.max_append_hashes(),
        "nodes":a.node_count(),"node_bytes":Archive::node_bytes(),"node_counts":a.node_counts(),"node_capacities":a.node_capacities(),
        "retained_payload_bytes":a.retained_payload_bytes(),"allocated_bytes":log.allocated_bytes(),
        "manager_allocated_bytes":log.manager_allocated_bytes(),"stack_ops":log.stack_ops(),"max_stack_ops":log.max_stack_ops(),
        "manager_and_program_setup_ns":setup_ns,"public_program_allocated_bytes":log.program_allocated_bytes(),"program_max_joins":log.program_max_joins(),
        "root_digest":a.root().digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "historical_checkpoint_ns_per_query":checkpoint_cost(a,seed),
        "queries":([1,16,1024,n/2].map(|delta| history(a,radix,levels,mode,seed,delta)))});
    println!("{row}");
}
