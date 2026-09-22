use crate::*;
use ats_prefix_size_experiment as base;
use sha2::{Digest,Sha384};

fn mode(m:Mode) -> base::Mode {
    match m { Mode::Flat=>base::Mode::Flat,Mode::Nested=>base::Mode::Nested,Mode::Nested8=>base::Mode::Nested8,Mode::Buffered=>base::Mode::Buffered }
}
fn cp(a:Summary,b:base::Summary) { assert_eq!(a.size,b.size); assert_eq!(a.digest,b.digest); }
fn inclusion(a:&InclusionProof,b:&base::InclusionProof) {
    assert_eq!(a.steps.len(),b.steps.len());
    for (a,b) in a.steps.iter().zip(&b.steps) {
        assert_eq!(a.slot,b.slot); assert_eq!(a.siblings.len(),b.siblings.len());
        for (&a,&b) in a.siblings.iter().zip(&b.siblings) { cp(a,b); }
    }
}
fn consistency(a:&ConsistencyProof,b:&base::ConsistencyProof) {
    assert_eq!(a.cut.len(),b.cut.len()); assert_eq!(a.old,b.old); assert_eq!(a.new,b.new);
    for (&a,&b) in a.cut.iter().zip(&b.cut) { cp(a,b); }
}
fn random(state:&mut u64) -> u64 { *state^=*state<<13; *state^=*state>>7; *state^=*state<<17; *state }

#[test]
fn complete_archive_matches_frozen_roots_and_historical_proofs() {
    let mut counts=[0usize;3];
    for m in [Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered] {
        let mut archive=Archive::new([203;32],m,Select::available());
        let mut baseline=base::Belt::new([203;32],2,0,mode(m));
        for i in 0..4096u64 {
            archive.append(&i.to_be_bytes()).unwrap(); baseline.append(&i.to_be_bytes()).unwrap();
            cp(archive.root(),baseline.archive().root()); counts[0]+=1;
        }
        let reference=baseline.archive(); let verifier=archive.verifier();
        for n in 0..=4096 { cp(archive.checkpoint(n).unwrap(),reference.checkpoint(n).unwrap()); }
        for n in 0..=96 {
            for old in 0..=n {
                let proof=archive.consistency(old,n).unwrap(); consistency(&proof,&reference.consistency(old,n).unwrap());
                verifier.consistency(archive.checkpoint(old).unwrap(),archive.checkpoint(n).unwrap(),&proof).unwrap(); counts[1]+=1;
            }
        }
        for n in 1..=64 {
            for index in 0..n {
                let proof=archive.inclusion(n,index).unwrap(); inclusion(&proof,&reference.inclusion(n,index).unwrap());
                verifier.inclusion(archive.checkpoint(n).unwrap(),index,&index.to_be_bytes(),&proof).unwrap(); counts[2]+=1;
            }
        }
        let mut rng=22092026u64;
        for i in 0..768 {
            let n=1+random(&mut rng)%4096; let index=random(&mut rng)%n;
            let proof=archive.inclusion(n,index).unwrap(); inclusion(&proof,&reference.inclusion(n,index).unwrap());
            verifier.inclusion(archive.checkpoint(n).unwrap(),index,&index.to_be_bytes(),&proof).unwrap(); counts[2]+=1;
            let old=match i%4 { 0=>n-1,1=>n.saturating_sub(16),2=>n.saturating_sub(1024),_=>random(&mut rng)%(n+1) };
            let proof=archive.consistency(old,n).unwrap(); consistency(&proof,&reference.consistency(old,n).unwrap());
            verifier.consistency(archive.checkpoint(old).unwrap(),archive.checkpoint(n).unwrap(),&proof).unwrap(); counts[1]+=1;
        }
    }
    eprintln!("{} native append roots; {} detached histories; {} detached inclusions",counts[0],counts[1],counts[2]);
}

#[test]
fn logical_payload_and_hash_counts_match_python_archive() {
    let rows:serde_json::Value=serde_json::from_str(include_str!("../../hash-results.json")).unwrap();
    for (m,row) in [Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered].into_iter().zip(rows.as_array().unwrap()) {
        let mut archive=Archive::new([203;32],m,Select::Portable);
        for i in 0..1024u64 {
            let digest=Sha384::digest(i.to_be_bytes()); let record=digest[..(i%49) as usize].repeat((i%5) as usize);
            archive.append(&record).unwrap();
        }
        assert_eq!(archive.internal_hashes(),row["internal_hashes"].as_u64().unwrap());
        assert_eq!(archive.max_append_hashes(),row["max_append_internal_hashes"].as_u64().unwrap());
        assert_eq!(archive.retained_payload_bytes() as u64,row["persistent_payload_bytes"].as_u64().unwrap());
        assert_eq!(archive.rank_payload_bytes() as u64,row["rank_payload_bytes"].as_u64().unwrap());
        assert_eq!(archive.reuse_counts(),[row["physical_joins_reused"].as_u64().unwrap(),row["outer_operations_reused"].as_u64().unwrap()]);
        for (actual,field) in [(archive.physical_counts(),"physical_hashes_by_height"),(archive.inner_counts(),"inner_hashes_by_height")] {
            let expected=row[field].as_array().unwrap();
            for (i,&count) in actual.iter().enumerate() { assert_eq!(count,expected.get(i).and_then(|x|x.as_u64()).unwrap_or(0) as usize); }
        }
        assert!(archive.allocated_bytes()>archive.retained_payload_bytes()+archive.public_allocated_bytes());
    }
}

#[test]
fn capacity_context_and_proof_mutations_are_rejected() {
    let mut archive=Archive::with_limit([17;32],Mode::Nested,Select::available(),65).unwrap();
    for i in 0..65u64 { archive.append(&i.to_be_bytes()).unwrap(); }
    let before=archive.root(); let counts=archive.node_counts();
    assert!(archive.append(b"overflow").is_err()); assert_eq!(archive.root(),before); assert_eq!(archive.node_counts(),counts);
    assert!(archive.checkpoint(66).is_err()); assert!(archive.inclusion(65,65).is_err()); assert!(archive.consistency(65,64).is_err());
    let proof=archive.inclusion(65,31).unwrap(); let verifier=archive.verifier();
    assert!(verifier.inclusion(before,31,b"wrong record",&proof).is_err());
    assert!(Verifier::new([18;32],2,0,Mode::Nested).inclusion(before,31,&31u64.to_be_bytes(),&proof).is_err());
    let old=archive.checkpoint(64).unwrap(); let mut history=archive.consistency(64,65).unwrap();
    history.cut[0].size+=1; assert!(verifier.consistency(old,before,&history).is_err());
    let full=Archive::new([17;32],Mode::Buffered,Select::available());
    let bound=full.storage_capacity(); assert!(bound<CAPACITY);
    assert!(Archive::with_limit([17;32],Mode::Buffered,Select::available(),bound+1).is_err());
    assert!(4u128*(3*6)*(bound as u128+1)<=isize::MAX as u128);
}
