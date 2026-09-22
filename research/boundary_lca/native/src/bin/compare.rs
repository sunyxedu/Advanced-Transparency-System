use ats_boundary_lca_experiment::{Archive, Belt, ConsistencyProof, BoundaryProof, BoundaryVerifier, Mode, Summary};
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
    let generic=a.verifier(); let guided=BoundaryVerifier::new([203;32],radix,levels,mode);
    let mut gp: Vec<BoundaryProof>=Vec::new(); let mut bp: Vec<ConsistencyProof>=Vec::new(); let mut np: Vec<ConsistencyProof>=Vec::new();
    let mut bg=Vec::new(); let mut gg=Vec::new(); let mut ng=Vec::new(); let mut bv=Vec::new(); let mut gv=Vec::new();
    let mut rounds=Vec::new();
    // All six generation orders on identical batches. Original and fused
    // reference proofs have identical bytes and use the same verifier.
    let orders=[[0,1,2],[1,2,0],[2,0,1],[0,2,1],[2,1,0],[1,0,2]];
    for round in 0..6 {
        let first=((round+seed)%2) as usize;
        let order=orders[((round+seed)%6) as usize];
        for algorithm in order {
            if algorithm==0 {
                let begin=Instant::now();
                let proofs=queries.iter().map(|&(m,n,_,_)| a.consistency(black_box(m),black_box(n)).unwrap()).collect::<Vec<_>>();
                ng.push(begin.elapsed().as_nanos() as f64/queries.len() as f64); np=proofs;
            } else if algorithm==1 {
                let begin=Instant::now();
                let proofs=queries.iter().map(|&(m,n,_,_)| a.fused_consistency(black_box(m),black_box(n)).unwrap().proof).collect::<Vec<_>>();
                bg.push(begin.elapsed().as_nanos() as f64/queries.len() as f64); bp=proofs;
            } else {
                let begin=Instant::now();
                let proofs=queries.iter().map(|&(m,n,_,_)| a.boundary_consistency(black_box(m),black_box(n)).unwrap()).collect::<Vec<_>>();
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
        rounds.push(json!({"round":round,"generation_order":order.map(|i| ["original","fused","boundary"][i]),
            "original_generation_ns":ng.last(),
            "fused_generation_ns":bg.last(),"boundary_generation_ns":gg.last(),
            "fused_verification_ns":bv.last(),"boundary_verification_ns":gv.last()}));
    }
    let mut counts=Vec::new(); let mut old_bytes=Vec::new(); let mut new_bytes=Vec::new();
    let mut blocks=Vec::new(); let mut instructions=Vec::new(); let mut summary_reads=Vec::new();
    let mut lcas=Vec::new(); let mut metas=Vec::new(); let mut selects=Vec::new(); let mut steps=Vec::new();
    let mut reductions=Vec::new();
    for (((&(m,n,old,new),base),proof),original) in queries.iter().zip(&bp).zip(&gp).zip(&np) {
        assert_eq!(original.cut,base.cut); assert_eq!(original.old,base.old); assert_eq!(original.new,base.new);
        assert_eq!(proof.cut,base.cut);
        let translated=guided.translate(m,n,proof).unwrap();
        assert_eq!(translated.old,base.old); assert_eq!(translated.new,base.new);
        let (x,y)=guided.consistency(old,new,proof).unwrap();
        counts.push(base.cut.len() as f64); old_bytes.push(base.logical_bytes() as f64); new_bytes.push(proof.logical_bytes() as f64);
        blocks.push(base.closure_blocks() as f64); instructions.push((base.old.len()+base.new.len()) as f64);
        let prefix=base.old.iter().filter(|&&op| op==0).count();
        summary_reads.push((2*base.refinement_splits+base.cut.len()+prefix) as f64);
        lcas.push((x.lca_calls+y.lca_calls) as f64); metas.push((x.meta_lca_calls+y.meta_lca_calls) as f64);
        selects.push((x.selections+y.selections) as f64); steps.push((x.selection_steps+y.selection_steps) as f64);
        reductions.push((x.reductions+y.reductions) as f64);
    }
    let wires: Vec<_>=gp.iter().map(|p| p.encode()).collect();
    let begin=Instant::now();
    for _ in 0..8 { for wire in &wires { black_box(BoundaryProof::decode(black_box(wire),a.len() as usize).unwrap()); } }
    let decode_ns=begin.elapsed().as_nanos() as f64/(8*queries.len()) as f64;
    json!({"query":"consistency","delta":delta,"samples":queries.len(),"rounds":rounds,
        "mean_cut":mean(&counts),"max_cut":counts.iter().copied().fold(0.0,f64::max),"mean_closure_blocks":mean(&blocks),"wrapper_blocks":2,
        "mean_closing_operations":mean(&instructions),"mean_fused_summary_reads":mean(&summary_reads),
        "program_generation_tree_walks":0,"mean_logical_bytes":mean(&old_bytes),
        "generation_ns_per_query":median(&bg),"original_generation_ns_per_query":median(&ng),
        "best_reference_generation_ns_per_query":median(&bg).min(median(&ng)),"verification_ns_per_query":median(&bv),
        "boundary":{"mean_logical_bytes":mean(&new_bytes),"generation_ns_per_query":median(&gg),"verification_ns_per_query":median(&gv),
            "mean_lca_queries":mean(&lcas),"mean_meta_lca_queries":mean(&metas),"mean_range_selections":mean(&selects),
            "mean_selection_steps":mean(&steps),"mean_reductions":mean(&reductions),
            "public_geometry_allocated_bytes":guided.geometry_allocated_bytes(),"wire_decode_ns_per_query":decode_ns}})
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
