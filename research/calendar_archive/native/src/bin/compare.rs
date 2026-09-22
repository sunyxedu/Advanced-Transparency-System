use ats_calendar_archive_experiment::{Archive,Mode,Select,Summary,InclusionProof,ConsistencyProof};
use ats_boundary_lca_experiment as reference;
use serde_json::{Value,json};
use std::hint::black_box;
use std::time::Instant;

fn random(x:&mut u64) -> u64 { *x^=*x<<13; *x^=*x>>7; *x^=*x<<17; *x }
fn median(x:&[f64]) -> f64 { let mut y=x.to_vec();y.sort_by(f64::total_cmp);(y[(y.len()-1)/2]+y[y.len()/2])/2.0 }
fn mean(x:&[usize]) -> f64 { x.iter().sum::<usize>() as f64/x.len() as f64 }
fn mode(m:Mode) -> reference::Mode {
    match m { Mode::Flat=>reference::Mode::Flat,Mode::Nested=>reference::Mode::Nested,Mode::Nested8=>reference::Mode::Nested8,Mode::Buffered=>reference::Mode::Buffered }
}
fn same(a:Summary,b:reference::Summary) { assert_eq!(a.size,b.size);assert_eq!(a.digest,b.digest); }
fn same_inclusion(a:&InclusionProof,b:&reference::InclusionProof) {
    assert_eq!(a.steps.len(),b.steps.len());
    for (a,b) in a.steps.iter().zip(&b.steps) {
        assert_eq!(a.slot,b.slot); assert_eq!(a.siblings.len(),b.siblings.len());
        for (&a,&b) in a.siblings.iter().zip(&b.siblings) { same(a,b); }
    }
}
fn same_history(a:&ConsistencyProof,b:&reference::ConsistencyProof) {
    assert_eq!(a.cut.len(),b.cut.len());assert_eq!(a.old,b.old);assert_eq!(a.new,b.new);
    for (&a,&b) in a.cut.iter().zip(&b.cut) { same(a,b); }
}
fn history(a:&Archive,b:&reference::Archive,seed:u64,delta:u64) -> Value {
    let mut rng=seed; let q:Vec<_>=(0..256).map(|_|{let n=delta+1+random(&mut rng)%(a.len()-delta);(n-delta,n)}).collect();
    let mut original=Vec::new();let mut fused=Vec::new();let mut candidate=Vec::new();
    let mut ot=Vec::new();let mut ft=Vec::new();let mut ct=Vec::new();let mut rounds=Vec::new();
    for (round,order) in [[0,1,2],[2,1,0],[1,2,0],[0,2,1],[2,0,1],[1,0,2]].into_iter().enumerate() {
        for which in order {
            let begin=Instant::now();
            match which {
                0=>{ original=q.iter().map(|&(m,n)|b.consistency(black_box(m),black_box(n)).unwrap()).collect::<Vec<_>>();ot.push(begin.elapsed().as_nanos() as f64/q.len() as f64);black_box(&original); }
                1=>{ fused=q.iter().map(|&(m,n)|b.fused_consistency(black_box(m),black_box(n)).unwrap().proof).collect::<Vec<_>>();ft.push(begin.elapsed().as_nanos() as f64/q.len() as f64);black_box(&fused); }
                _=>{ candidate=q.iter().map(|&(m,n)|a.consistency(black_box(m),black_box(n)).unwrap()).collect::<Vec<_>>();ct.push(begin.elapsed().as_nanos() as f64/q.len() as f64);black_box(&candidate); }
            }
        }
        rounds.push(json!({"round":round,"order":order,"original_ns":ot.last(),"fused_ns":ft.last(),"calendar_ns":ct.last()}));
    }
    let checkpoints:Vec<_>=q.iter().map(|&(m,n)|{
        let old=b.checkpoint(m).unwrap();let new=b.checkpoint(n).unwrap();
        same(a.checkpoint(m).unwrap(),old);same(a.checkpoint(n).unwrap(),new);(old,new)
    }).collect();
    for ((c,f),o) in candidate.iter().zip(&fused).zip(&original) {
        same_history(c,f);same_history(c,o);assert_eq!(c.logical_bytes(),f.logical_bytes());
    }
    let verifier=b.verifier();let mut vt=Vec::new();
    for _ in 0..4 {
        let begin=Instant::now();
        for _ in 0..8 { for (&(old,new),proof) in checkpoints.iter().zip(&fused) { verifier.consistency(black_box(old),black_box(new),black_box(proof)).unwrap(); } }
        vt.push(begin.elapsed().as_nanos() as f64/(8*q.len()) as f64);
    }
    json!({"query":"consistency","delta":delta,"samples":q.len(),"rounds":rounds,
        "original_generation_ns":median(&ot),"fused_generation_ns":median(&ft),"best_reference_generation_ns":median(&ot).min(median(&ft)),
        "calendar_generation_ns":median(&ct),"common_verification_ns":median(&vt),
        "mean_cut":mean(&candidate.iter().map(|p|p.cut.len()).collect::<Vec<_>>()),
        "mean_logical_bytes":mean(&candidate.iter().map(ConsistencyProof::logical_bytes).collect::<Vec<_>>()),
        "mean_closure_blocks":mean(&candidate.iter().map(ConsistencyProof::closure_blocks).collect::<Vec<_>>())})
}
fn inclusion(a:&Archive,b:&reference::Archive,seed:u64,kind:&str,record_bytes:usize) -> Value {
    let mut rng=seed;
    let q:Vec<_>=(0..256).map(|_|{
        let n=if kind=="historical_uniform" { 1+random(&mut rng)%a.len() } else { a.len() };
        let i=match kind { "first"=>0,"last"=>n-1,"r2"=>n-2,"r16"=>n-16,"r256"=>n-256,_=>random(&mut rng)%n };(n,i)
    }).collect();
    let mut bp=Vec::new();let mut cp=Vec::new();let mut bt=Vec::new();let mut ct=Vec::new();let mut rounds=Vec::new();
    for round in 0..6 {
        for j in 0..2 {
            let which=(round+j)%2;let begin=Instant::now();
            if which==0 { bp=q.iter().map(|&(n,i)|b.inclusion(black_box(n),black_box(i)).unwrap()).collect::<Vec<_>>();bt.push(begin.elapsed().as_nanos() as f64/q.len() as f64);black_box(&bp); }
            else { cp=q.iter().map(|&(n,i)|a.inclusion(black_box(n),black_box(i)).unwrap()).collect::<Vec<_>>();ct.push(begin.elapsed().as_nanos() as f64/q.len() as f64);black_box(&cp); }
        }
        rounds.push(json!({"round":round,"calendar_first":round%2!=0,"reference_ns":bt.last(),"calendar_ns":ct.last()}));
    }
    let checkpoints:Vec<_>=q.iter().map(|&(n,_)|{let cp=b.checkpoint(n).unwrap();same(a.checkpoint(n).unwrap(),cp);cp}).collect();
    for (a,b) in cp.iter().zip(&bp) { same_inclusion(a,b); }
    let records:Vec<_>=q.iter().map(|&(_,i)|{let mut r=vec![0;record_bytes];r[..8].copy_from_slice(&i.to_be_bytes());r}).collect();
    let verifier=b.verifier();let mut vt=Vec::new();
    for _ in 0..4 {
        let begin=Instant::now();
        for _ in 0..8 { for (((&(_,i),&cp),record),proof) in q.iter().zip(&checkpoints).zip(&records).zip(&bp) {
            verifier.inclusion(black_box(cp),black_box(i),black_box(record),black_box(proof)).unwrap();
        } }
        vt.push(begin.elapsed().as_nanos() as f64/(8*q.len()) as f64);
    }
    json!({"query":"inclusion","mode":kind,"samples":q.len(),"rounds":rounds,
        "reference_generation_ns":median(&bt),"calendar_generation_ns":median(&ct),"common_verification_ns":median(&vt),
        "mean_logical_bytes":mean(&cp.iter().map(InclusionProof::logical_bytes).collect::<Vec<_>>()),
        "mean_siblings":mean(&cp.iter().map(InclusionProof::siblings).collect::<Vec<_>>())})
}

fn checkpoints(a:&Archive,b:&reference::Archive,seed:u64) -> Value {
    let mut rng=seed;let ends:Vec<_>=(0..256).map(|_|1+random(&mut rng)%a.len()).collect();
    let mut bt=Vec::new();let mut ct=Vec::new();
    for round in 0..6 { for j in 0..2 {
        let begin=Instant::now();
        if (round+j)%2==0 {
            for _ in 0..8 { for &n in &ends { black_box(b.checkpoint(black_box(n)).unwrap()); } }
            bt.push(begin.elapsed().as_nanos() as f64/(8*ends.len()) as f64);
        } else {
            for _ in 0..8 { for &n in &ends { black_box(a.checkpoint(black_box(n)).unwrap()); } }
            ct.push(begin.elapsed().as_nanos() as f64/(8*ends.len()) as f64);
        }
    } }
    json!({"samples":ends.len(),"reference_ns":median(&bt),"calendar_ns":median(&ct)})
}

fn main() {
    let args:Vec<_>=std::env::args().collect();
    let m=[Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered].into_iter().find(|m|m.name()==args[1]).unwrap();
    let n:u64=args[2].parse().unwrap();let seed:u64=args[3].parse().unwrap();
    let selection=if args.get(4).is_some_and(|x|x=="portable") { Select::Portable } else { Select::available() };
    let record_bytes:usize=args.get(5).map_or(8,|x|x.parse().unwrap());
    assert!(n>1024 && seed>0 && record_bytes>=8);
    let mut own=None;let mut reference=None;
    let mut setup=[0u128;2];let mut append=[0f64;2];
    let order=if seed%2==0 { [0,1] } else { [1,0] };
    for which in order {
        let begin=Instant::now();
        if which==0 {
            let mut b=reference::Belt::new([203;32],2,0,mode(m));setup[0]=begin.elapsed().as_nanos();
            let mut record=vec![0;record_bytes];let begin=Instant::now();
            for i in 0..n { record[..8].copy_from_slice(&i.to_be_bytes());b.append(black_box(&record)).unwrap(); }
            append[0]=begin.elapsed().as_nanos() as f64/n as f64;reference=Some(b);
        } else {
            let mut a=Archive::new([203;32],m,selection);setup[1]=begin.elapsed().as_nanos();
            let mut record=vec![0;record_bytes];let begin=Instant::now();
            for i in 0..n { record[..8].copy_from_slice(&i.to_be_bytes());a.append(black_box(&record)).unwrap(); }
            append[1]=begin.elapsed().as_nanos() as f64/n as f64;own=Some(a);
        }
    }
    let own=own.unwrap();let reference=reference.unwrap();let old=reference.archive();same(own.root(),old.root());
    let inclusion_queries:Vec<_>=["first","uniform","historical_uniform","last","r2","r16","r256"].into_iter().map(|q|inclusion(&own,old,seed,q,record_bytes)).collect();
    let histories:Vec<_>=[1,16,1024,n/2].into_iter().map(|d|history(&own,old,seed,d)).collect();
    let result=json!({"mode":m.name(),"n":n,"seed":seed,"record_bytes":record_bytes,"append_order":order,
        "selector":format!("{selection:?}"),"root_digest":own.root().digest.iter().map(|x|format!("{x:02x}")).collect::<String>(),
        "checkpoint_wrapper_blocks":n,"leaf_compression_blocks":n*Summary::leaf_compression_blocks(record_bytes) as u64,
        "reference":{"setup_ns":setup[0],"append_ns_per_record":append[0],"internal_hashes":old.internal_hashes(),
            "max_append_hashes":reference.max_append_hashes(),"payload_bytes":old.retained_payload_bytes(),"allocated_bytes":reference.allocated_bytes(),
            "public_setup_allocated_bytes":reference.program_allocated_bytes(),"node_counts":old.node_counts(),"node_capacities":old.node_capacities()},
        "calendar":{"setup_ns":setup[1],"append_ns_per_record":append[1],"internal_hashes":own.internal_hashes(),
            "max_append_hashes":own.max_append_hashes(),"payload_bytes":own.retained_payload_bytes(),"allocated_bytes":own.allocated_bytes(),
            "public_setup_allocated_bytes":own.public_allocated_bytes(),"storage_capacity":own.storage_capacity(),
            "node_counts":own.node_counts(),"physical_hashes_by_height":own.physical_counts(),"inner_hashes_by_height":own.inner_counts(),
            "rank_payload_bytes":own.rank_payload_bytes(),"reuse_counts":own.reuse_counts()},
        "historical_checkpoints":checkpoints(&own,old,seed),"inclusions":inclusion_queries,"histories":histories,
        "verification":"Identical proof values and one common frozen verifier; no independent algorithmic verification change"});
    println!("{result}");
}
