//! Complete digest-Event archive and independent auditor allocation accounting.
//! Raw bytes, mapping, transport and certification remain outside this screen.
use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicUsize,Ordering::Relaxed};
use ats_counter_certificates_research::*;
use sha2::{Digest,Sha256};

struct Accounting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
fn added(n: usize) { let now=LIVE.fetch_add(n,Relaxed)+n;PEAK.fetch_max(now,Relaxed); }
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p=unsafe{System.alloc(l)};if !p.is_null(){added(l.size());CALLS.fetch_add(1,Relaxed);}p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p=unsafe{System.alloc_zeroed(l)};if !p.is_null(){added(l.size());CALLS.fetch_add(1,Relaxed);}p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {unsafe{System.dealloc(p,l)};LIVE.fetch_sub(l.size(),Relaxed);}
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let out=unsafe{System.realloc(p,l,n)};if !out.is_null(){
            if n>=l.size(){added(n-l.size());}else{LIVE.fetch_sub(l.size()-n,Relaxed);}CALLS.fetch_add(1,Relaxed);
        }out
    }
}
#[global_allocator] static ALLOCATOR: Accounting=Accounting;
fn key(i: usize) -> Hash {Sha256::digest((i as u64).to_be_bytes()).into()}
fn fixture(reference: TemporalRef, draw: SharedSeedDraw) -> Option<SharedSeedCoefficient> {
    let (phase,attempt,index)=match draw {SharedSeedDraw::Primary{attempt}=>(0,attempt,0),SharedSeedDraw::Secondary{attempt,index}=>(1,attempt,index)};
    let (tag,part)=match reference.kind{TemporalKind::Leaf=>(0,0),TemporalKind::Prefix(i)=>(1,i),TemporalKind::Suffix(i)=>(2,i)};
    let mut h=Sha256::new();h.update(b"temporal capacity fixture, not RNG validation");
    for n in [reference.height as usize,reference.start,tag,part as usize,phase,attempt,index]{h.update((n as u64).to_be_bytes());}
    let bytes:Hash=h.finalize().into();let mut a=std::array::from_fn(|i|u64::from_le_bytes(bytes[8*i..8*i+8].try_into().unwrap()));a[0]|=1;Some(a)
}
fn main() {
    let mut args=std::env::args().skip(1);
    let a:u8=args.next().expect("arity log").parse().unwrap();
    let n:usize=args.next().expect("Events").parse().unwrap();
    let pattern=args.next().expect("fresh/hot/mixed");assert!(args.next().is_none()&&n>0);drop(args);
    assert!(["fresh","hot","mixed"].contains(&pattern.as_str()));
    let base=LIVE.load(Relaxed);PEAK.store(base,Relaxed);CALLS.store(0,Relaxed);
    let context=TemporalContext{log_id:[0x61;32],arity_log:a,failure_bits:128};
    let mut archive=TemporalArchive::new(context).unwrap();let mut audit=TemporalAudit::new(context).unwrap();
    for i in 0..n {
        let label=match pattern.as_str(){"fresh"=>i,"hot"=>0,_=>i%17};
        let own=Event{key:key(label),record:key(i+1_000_000)};
        let (cp,recipe)=archive.append(own,fixture).unwrap();assert_eq!(audit.append(own,&recipe,cp).unwrap(),cp);
        drop(recipe);
        assert_eq!(LIVE.load(Relaxed)-base,archive.memory().heap_bytes()+audit.heap_bytes());
    }
    let peak=PEAK.load(Relaxed)-base;let allocations=CALLS.load(Relaxed);
    let memory=archive.memory();let auditor=audit.heap_bytes();let work=archive.work();
    let r=1usize<<a;let mut child=1;let mut expected_tables=0;let mut expected_rows=0u128;
    while child<=n {
        let full=n/(r*child);let q=(n/child)%r;
        expected_tables+=full*(2*r-1)+q;expected_rows+=(child as u128)*(full*r*r+q*(q+1)/2) as u128;
        child=match child.checked_mul(r){Some(c)=>c,None=>break};
    }
    assert_eq!(work.tables,expected_tables);assert_eq!(work.source_row_visits,expected_rows);
    assert_eq!(audit.accepted_tables(),expected_tables);assert_eq!(audit.source_row_visits(),expected_rows);
    let mut queries=0;let mut extensions=0;let mut max_probes=0;
    for count in [0,1,n/2,n] {
        let cp=archive.checkpoint(count).unwrap();
        for label in [0,1,16,n/2,n+7] {
            let (proof,q)=archive.history(count,key(label)).unwrap();assert!(verify_temporal_history(context,cp,key(label),&proof));
            max_probes=max_probes.max(q.posting_probes);queries+=1;
        }
        let proof=archive.extension(count,n).unwrap();
        assert!(verify_temporal_extension(context,cp,archive.current().unwrap(),&proof));extensions+=1;
    }
    assert_eq!(LIVE.load(Relaxed)-base,memory.heap_bytes()+auditor);
    drop(archive);assert_eq!(LIVE.load(Relaxed)-base,auditor);drop(audit);assert_eq!(LIVE.load(Relaxed),base);
    println!(concat!("{{\"kind\":\"temporal-native-event-archive-capacity\",\"arity_log\":{},\"events\":{},\"pattern\":\"{}\",",
        "\"producer_heap_bytes\":{},\"auditor_heap_bytes\":{},\"construction_peak_extra_bytes\":{},\"allocation_calls\":{},",
        "\"event_storage_bytes\":{},\"manifest_bytes\":{},\"table_bytes\":{},\"source_bytes\":{},\"checkpoint_bytes\":{},",
        "\"directory_bytes\":{},\"head_bytes\":{},\"stamp_bytes\":{},\"tables\":{},\"source_row_visits\":{},",
        "\"coefficient_requests\":{},\"coefficient_draws\":{},\"primary_key_evaluations\":{},\"secondary_key_evaluations\":{},",
        "\"structural_hashes\":{},\"source_parent_hashes\":{},\"source_fold_hashes\":{},",
        "\"historical_queries\":{},\"extensions\":{},\"max_posting_probes\":{},\"every_append_capacity_matches\":true,\"each_drop_matches\":true}}"),
        a,n,pattern,memory.heap_bytes(),auditor,peak,allocations,memory.events,memory.manifests,memory.tables,memory.source,
        memory.checkpoints,memory.directory,memory.heads,memory.stamps,work.tables,work.source_row_visits,work.coefficient_requests,
        work.coefficient_draws,work.primary_key_evaluations,work.secondary_key_evaluations,work.authenticated_hashes.hashes,
        work.source_parent_hashes,work.source_fold_hashes,queries,extensions,max_probes);
}
