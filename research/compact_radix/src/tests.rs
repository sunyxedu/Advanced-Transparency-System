use super::*;
use ats_delayed_radix_experiment as materialized;
use std::sync::Arc;

const CONTEXT: [u8;32] = [0x43;32];
fn record(i: u64) -> Vec<u8> {
    if i % 7 == 0 { return vec![]; }
    if i % 5 == 0 { return b"repeated arbitrary record".to_vec(); }
    let mut out = i.to_be_bytes().to_vec();
    out.extend(std::iter::repeat_n((31*i) as u8,(i%83) as usize));
    out
}
fn program(mode: &str) -> Arc<Program> {
    Arc::new(if mode == "flat" { Program::flat(128) } else { Program::with_flat_prefix(128,8) })
}
fn hex(digest: &[u8]) -> String { digest.iter().map(|b| format!("{b:02x}")).collect() }

fn golden<const B: usize>(mode: &str, roots: &[serde_json::Value]) {
    let program = program(mode);
    let mut log = Belt::<B>::new(CONTEXT,program.clone());
    let verifier = CanonicalVerifier::<B>::new(CONTEXT,program);
    for row in roots {
        let n = row["size"].as_u64().unwrap();
        while log.archive().len() < n {
            let i = log.archive().len(); log.append(&record(i)).unwrap();
        }
        assert_eq!(hex(&log.archive().root().digest),row["digest"].as_str().unwrap());
        if n > 0 {
            for i in [0,n/2,n-1] {
                let proof = log.archive().canonical_inclusion(n,i).unwrap();
                verifier.inclusion(log.archive().root(),i,&record(i),&proof).unwrap();
            }
            for m in [0,n/2,n-1,n] {
                let proof = log.archive().canonical_consistency(m,n).unwrap();
                verifier.consistency(log.archive().checkpoint(m).unwrap(),log.archive().root(),&proof).unwrap();
            }
        }
        let count: u64 = log.archive().powers.iter().enumerate().map(|(h,&power)| n.saturating_sub(log.archive().delays[h])/power).sum();
        assert_eq!(log.archive().retained_hashes() as u64,count);
        if B == 2 && n > 0 { assert_eq!(count,2*n-(n+1).ilog2() as u64); }
    }
    // Force reconstruction after future mountain slots have also appeared.
    for row in roots {
        let n = row["size"].as_u64().unwrap();
        assert_eq!(hex(&log.archive().checkpoint(n).unwrap().digest),row["digest"].as_str().unwrap());
    }
}

#[test]
fn compact_roots_and_archive_counts_match_548_independent_fixtures() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!("../../radix_delayed/native/fixtures/roots.json")).unwrap();
    for profile in fixtures.as_array().unwrap() {
        let mode = profile["mode"].as_str().unwrap();
        let roots = profile["roots"].as_array().unwrap();
        match profile["radix"].as_u64().unwrap() {
            2 => golden::<2>(mode,roots), 3 => golden::<3>(mode,roots), _ => unreachable!(),
        }
    }
}

fn detached<const B: usize>(mode: &str) {
    let program = program(mode);
    let mut log = Belt::<B>::new(CONTEXT,program.clone());
    let mat_program = Arc::new(if mode == "flat" { materialized::Program::flat(128) }
                              else { materialized::Program::with_flat_prefix(128,8) });
    let mut full = materialized::Belt::<B>::new(CONTEXT,mat_program);
    let mut inclusions = Vec::new();
    let mut extensions = Vec::new();
    let mut roots = vec![Summary::empty(&CONTEXT)];
    for n in 1..=129 {
        let data = record(n-1);
        log.append(&data).unwrap(); full.append(&data).unwrap();
        assert_eq!(log.archive().root(),full.archive().root());
        roots.push(log.archive().root());
        for i in 0..n {
            let proof = log.archive().inclusion(n,i).unwrap();
            let other = full.archive().inclusion(n,i).unwrap();
            assert_eq!(proof.steps.len(),other.steps.len());
            for (a,b) in proof.steps.iter().zip(&other.steps) {
                assert_eq!(a.slot,b.slot); assert_eq!(a.siblings,b.siblings);
            }
            let canonical = DigestProof { hashes: proof.steps.iter().flat_map(|step| step.siblings.iter().map(|s| s.digest)).collect() };
            inclusions.push((n,i,proof,canonical));
        }
        for m in 0..=n {
            let proof = log.archive().consistency(m,n).unwrap();
            let other = full.archive().consistency(m,n).unwrap();
            assert_eq!(proof.cut,other.cut); assert_eq!(proof.old,other.old); assert_eq!(proof.new,other.new);
            let canonical = DigestProof { hashes: proof.cut.iter().map(|s| s.digest).collect() };
            extensions.push((m,n,proof,canonical));
        }
    }
    drop(log); drop(full);
    let generic = Verifier::new(CONTEXT);
    let canonical = CanonicalVerifier::<B>::new(CONTEXT,program);
    for (n,i,proof,digests) in inclusions {
        generic.inclusion(roots[n as usize],i,&record(i),&proof).unwrap();
        canonical.inclusion(roots[n as usize],i,&record(i),&digests).unwrap();
    }
    for (m,n,proof,digests) in extensions {
        generic.consistency(roots[m as usize],roots[n as usize],&proof).unwrap();
        canonical.consistency(roots[m as usize],roots[n as usize],&digests).unwrap();
    }
}
#[test]
fn detached_binary_flat() { detached::<2>("flat"); }
#[test]
fn detached_binary_nested() { detached::<2>("nested"); }
#[test]
fn detached_ternary_flat() { detached::<3>("flat"); }
#[test]
fn detached_ternary_nested() { detached::<3>("nested"); }

#[test]
fn canonical_verifier_rejects_malformed_transcripts() {
    let p = program("nested");
    let mut log = Belt::<3>::new(CONTEXT,p.clone());
    for i in 0..129 { log.append(&record(i)).unwrap(); }
    let old = log.archive().checkpoint(73).unwrap();
    let new = log.archive().root();
    let good = log.archive().canonical_consistency(73,129).unwrap();
    let inc = log.archive().canonical_inclusion(129,17).unwrap();
    drop(log);
    let v = CanonicalVerifier::<3>::new(CONTEXT,p.clone());
    for i in 0..good.hashes.len() {
        let mut bad = good.clone(); bad.hashes[i][0] ^= 1;
        assert!(v.consistency(old,new,&bad).is_err());
    }
    for i in 0..inc.hashes.len() {
        let mut bad = inc.clone(); bad.hashes[i][0] ^= 1;
        assert!(v.inclusion(new,17,&record(17),&bad).is_err());
    }
    for extra in [false,true] {
        let mut bad = good.clone();
        if extra { bad.hashes.push([0;48]); } else { bad.hashes.pop(); }
        assert!(v.consistency(old,new,&bad).is_err());
        let mut bad = inc.clone();
        if extra { bad.hashes.push([0;48]); } else { bad.hashes.pop(); }
        assert!(v.inclusion(new,17,&record(17),&bad).is_err());
    }
    assert!(v.inclusion(new,18,&record(17),&inc).is_err());
    assert!(v.inclusion(new,17,b"wrong",&inc).is_err());
    assert!(v.consistency(new,old,&good).is_err());
    assert!(CanonicalVerifier::<3>::new([0x44;32],p).consistency(old,new,&good).is_err());
    let mut conflicting = old; conflicting.digest[0] ^= 1;
    assert!(v.consistency(old,conflicting,&DigestProof::default()).is_err());
    let mut empty = Summary::empty(&CONTEXT); empty.digest[0] ^= 1;
    assert!(v.consistency(empty,new,&DigestProof::default()).is_err());
    let excessive = Summary { size: u64::MAX, digest: new.digest };
    assert!(v.consistency(old,excessive,&good).is_err());
}
