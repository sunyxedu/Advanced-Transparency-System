//! Requested-allocation accounting for the native interval primitive only.
//! Input representatives and their shared source store are separate. No timing,
//! RNG validation, semantic certification or complete log comparison here.
use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicUsize,Ordering::Relaxed};
use ats_counter_certificates_research::*;
use sha2::{Digest,Sha256};

struct Accounting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);
fn added(bytes: usize) { let live = LIVE.fetch_add(bytes,Relaxed)+bytes; PEAK.fetch_max(live,Relaxed); }
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() { added(layout.size()); CALLS.fetch_add(1,Relaxed); } p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() { added(layout.size()); CALLS.fetch_add(1,Relaxed); } p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe { System.dealloc(p,layout) }; LIVE.fetch_sub(layout.size(),Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let out = unsafe { System.realloc(p,layout,size) };
        if !out.is_null() {
            if size >= layout.size() { added(size-layout.size()); } else { LIVE.fetch_sub(layout.size()-size,Relaxed); }
            CALLS.fetch_add(1,Relaxed);
        } out
    }
}
#[global_allocator] static ALLOCATOR: Accounting = Accounting;

fn key(i: usize) -> Hash { Sha256::digest((i as u64).to_be_bytes()).into() }
fn fixture(draw: SharedSeedDraw) -> Option<SharedSeedCoefficient> {
    let (role,attempt,index) = match draw { SharedSeedDraw::Primary { attempt } => (0,attempt,0),
        SharedSeedDraw::Secondary { attempt,index } => (1,attempt,index) };
    let mut h = Sha256::new(); h.update(b"capacity fixture, not a randomness experiment");
    for n in [role,attempt,index] { h.update((n as u64).to_be_bytes()); }
    let bytes: Hash = h.finalize().into();
    let mut a = std::array::from_fn(|i| u64::from_le_bytes(bytes[8*i..8*i+8].try_into().unwrap()));
    a[0] |= 1; Some(a)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let d: usize = args.next().expect("distinct representatives").parse().unwrap();
    let stride: usize = args.next().expect("source position spacing").parse().unwrap();
    assert!(args.next().is_none() && d > 0 && stride > 0); drop(args);
    let span = d.checked_mul(stride).unwrap();
    let own: Vec<_> = (0..d).map(|i| SharedSeedEntry { key:key(i),position:i*stride }).collect();
    let base = LIVE.load(Relaxed); PEAK.store(base,Relaxed); CALLS.store(0,Relaxed);
    let (table,work) = SharedSeedTable::build([0x71;32],span,&own,SharedSeedLimits::lifetime(1,128).unwrap(),fixture).unwrap();
    let measured = LIVE.load(Relaxed)-base;
    let peak = PEAK.load(Relaxed)-base; let allocations = CALLS.load(Relaxed);
    let memory = table.memory();
    assert_eq!(memory.heap_bytes,measured);
    let mut queries = 0usize; let mut owners = 0usize; let mut max_inverse_calls = 0;
    {
        let descriptor = table.descriptor(); let recipe = table.recipe();
        assert_eq!(replay_shared_seed([0x71;32],span,&own,&recipe).unwrap().0,descriptor);
        if let SharedSeedDescriptor::Large(root) = descriptor {
            for i in (0..d).step_by((d/64).max(1)).chain(d..d+64) {
                let proof = table.prove_evaluation(key(i)).unwrap();
                let value = verify_shared_seed_evaluation([0x71;32],root,key(i),&proof).unwrap().0;
                assert_eq!(table.evaluate(key(i)),Some(value)); queries += 1;
                if let (Some(slot),true) = value {
                    let (p,w) = table.owner(slot,|p| (p%stride == 0).then(|| own.get(p/stride).map(|e| e.key)).flatten()).unwrap();
                    assert!(p < span && p%stride == 0); owners += 1;
                    max_inverse_calls = max_inverse_calls.max(w.forward_evaluations);
                }
            }
        }
    }
    assert_eq!(LIVE.load(Relaxed)-base,measured);
    drop(table); assert_eq!(LIVE.load(Relaxed),base);
    println!(concat!("{{\"kind\":\"shared-seed-native-component-capacity\",\"distinct\":{},\"source_span\":{},",
        "\"input_entries_heap_bytes\":{},\"header_bytes\":{},\"retained_heap_bytes\":{},\"construction_peak_extra_bytes\":{},",
        "\"construction_allocation_calls\":{},\"select_heap_bytes\":{},\"bit_field_bits\":{},\"pool_coefficients\":{},",
        "\"representative_bits\":{},\"inverse_bits\":{},\"coefficient_requests\":{},\"coefficient_draws\":{},",
        "\"primary_key_evaluations\":{},\"secondary_key_evaluations\":{},\"cleared_secondary_slots\":{},",
        "\"hashes\":{},\"hashed_bytes\":{},\"sha256_compressions\":{},\"detached_queries\":{},\"owners\":{},",
        "\"max_inverse_forward_calls\":{},\"capacity_matches_allocator\":true,\"drop_restores_live_bytes\":true}}"),
        d,span,own.capacity()*std::mem::size_of::<SharedSeedEntry>(),memory.header_bytes,measured,peak,allocations,
        memory.select_heap_bytes,memory.bit_field_bits,memory.pool_coefficients,memory.representative_bits,memory.inverse_bits,
        work.coefficient_requests,work.coefficient_draws,work.primary_key_evaluations,work.secondary_key_evaluations,
        work.cleared_secondary_slots,work.hashes.hashes,work.hashes.bytes,work.hashes.compressions,queries,owners,max_inverse_calls);
}
