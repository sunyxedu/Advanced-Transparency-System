use super::*;
use std::sync::Arc;

const CONTEXT: [u8; 32] = [0x43; 32];
fn record(i: u64) -> Vec<u8> {
    if i % 7 == 0 { return vec![]; }
    if i % 5 == 0 { return b"repeated arbitrary record".to_vec(); }
    let mut data = i.to_be_bytes().to_vec();
    data.extend(std::iter::repeat_n((31*i) as u8, (i%83) as usize));
    data
}
fn program(mode: &str) -> Arc<Program> {
    Arc::new(if mode == "flat" { Program::flat(128) } else { Program::with_flat_prefix(128, 8) })
}
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

fn check_golden<const B: usize>(mode: &str, roots: &[serde_json::Value]) {
    let mut log = Belt::<B>::new(CONTEXT, program(mode));
    let verifier = Verifier::new(CONTEXT);
    for row in roots {
        let n = row["size"].as_u64().unwrap();
        while log.archive().len() < n {
            let i = log.archive().len();
            log.append(&record(i)).unwrap();
        }
        assert_eq!(hex(&log.archive().root().digest), row["digest"].as_str().unwrap(), "b={B}, {mode}, n={n}");
        if n > 0 {
            for i in [0, n/2, n-1] {
                let proof = log.archive().inclusion(n, i).unwrap();
                verifier.inclusion(log.archive().root(), i, &record(i), &proof).unwrap();
            }
            for m in [0, n/2, n-1, n] {
                let proof = log.archive().consistency(m,n).unwrap();
                verifier.consistency(log.archive().checkpoint(m).unwrap(), log.archive().root(), &proof).unwrap();
            }
        }
    }
}

#[test]
fn streaming_roots_match_independent_python_formulas() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!("../fixtures/roots.json")).unwrap();
    for profile in fixtures.as_array().unwrap() {
        let mode = profile["mode"].as_str().unwrap();
        let roots = profile["roots"].as_array().unwrap();
        match profile["radix"].as_u64().unwrap() {
            2 => check_golden::<2>(mode, roots),
            3 => check_golden::<3>(mode, roots),
            _ => unreachable!(),
        }
    }
}

fn all_detached<const B: usize>(mode: &str) {
    let mut log = Belt::<B>::new(CONTEXT, program(mode));
    for i in 0..129 { log.append(&record(i)).unwrap(); }
    let roots: Vec<_> = (0..=129).map(|n| log.archive().checkpoint(n).unwrap()).collect();
    let mut inclusions = Vec::new();
    let mut extensions = Vec::new();
    for n in 1..=129 {
        for i in 0..n { inclusions.push((n, i, log.archive().inclusion(n,i).unwrap())); }
        for m in 0..=n { extensions.push((m,n,log.archive().consistency(m,n).unwrap())); }
    }
    drop(log);
    let verifier = Verifier::new(CONTEXT);
    for (n,i,proof) in inclusions {
        verifier.inclusion(roots[n as usize], i, &record(i), &proof).unwrap();
        assert!(verifier.inclusion(roots[n as usize], i, b"wrong record", &proof).is_err());
    }
    for (m,n,proof) in extensions {
        verifier.consistency(roots[m as usize], roots[n as usize], &proof).unwrap();
    }
}

#[test]
fn detached_binary_flat() { all_detached::<2>("flat"); }
#[test]
fn detached_binary_nested() { all_detached::<2>("nested"); }
#[test]
fn detached_ternary_flat() { all_detached::<3>("flat"); }
#[test]
fn detached_ternary_nested() { all_detached::<3>("nested"); }

#[test]
fn reject_mutated_transcripts_and_endpoints() {
    let mut log = Belt::<3>::new(CONTEXT, program("nested"));
    for i in 0..129 { log.append(&record(i)).unwrap(); }
    let archive = log.archive();
    let old = archive.checkpoint(73).unwrap();
    let new = archive.root();
    let good = archive.consistency(73,129).unwrap();
    let inc = archive.inclusion(129,17).unwrap();
    let verifier = Verifier::new(CONTEXT);
    for i in 0..good.cut.len() {
        let mut bad = good.clone(); bad.cut[i].digest[0] ^= 1;
        assert!(verifier.consistency(old,new,&bad).is_err());
        let mut bad = good.clone(); bad.cut[i].size = 0;
        assert!(verifier.consistency(old,new,&bad).is_err());
    }
    for i in 0..good.old.len() {
        let mut bad = good.clone(); bad.old[i] = 1;
        assert!(verifier.consistency(old,new,&bad).is_err());
    }
    for i in 0..good.new.len() {
        let mut bad = good.clone(); bad.new[i] = 4;
        assert!(verifier.consistency(old,new,&bad).is_err());
    }
    for i in 0..inc.steps.len() {
        let mut bad = inc.clone(); bad.steps[i].slot = 3;
        assert!(verifier.inclusion(new,17,&record(17),&bad).is_err());
        for j in 0..inc.steps[i].siblings.len() {
            let mut bad = inc.clone(); bad.steps[i].siblings[j].digest[0] ^= 1;
            assert!(verifier.inclusion(new,17,&record(17),&bad).is_err());
        }
    }
    assert!(verifier.consistency(new,old,&good).is_err());
    assert!(verifier.inclusion(new,18,&record(17),&inc).is_err());
    assert!(Verifier::new([0x44;32]).consistency(old,new,&good).is_err());
    assert!(Verifier::new([0x44;32]).inclusion(new,17,&record(17),&inc).is_err());
    let mut conflicting = old; conflicting.digest[0] ^= 1;
    assert!(verifier.consistency(old,conflicting,&ConsistencyProof::default()).is_err());
    let mut empty = Summary::empty(&CONTEXT); empty.digest[0] ^= 1;
    assert!(verifier.consistency(empty,new,&ConsistencyProof::default()).is_err());
    let mut excessive = good.clone(); excessive.cut[0].size = u64::MAX;
    assert!(verifier.consistency(old,new,&excessive).is_err());
}

#[test]
fn merge_calendar_matches_integer_births() {
    fn check<const B: usize>() {
        let mut calendar = crate::calendar::Calendar::<B>::new();
        for n in 1..=200_000u64 {
            let mut z = (B as u64-1)*n+1;
            let mut height = 1u32;
            while z % B as u64 == 0 { z /= B as u64; height += 1; }
            let power = (B as u64).pow(height);
            let delay = ((B as u64).pow(height-1)-1)/(B as u64-1);
            let expected = (z % B as u64 == 1 && n >= power+delay).then_some(height as usize);
            assert_eq!(calendar.next(n),expected);
        }
    }
    check::<2>(); check::<3>();
}

#[test]
fn preserved_reference_matches_binary_specialization() {
    let mut reference = ats_binary_mmb_reference::Belt::<ats_binary_mmb_reference::Sha384>::new(CONTEXT);
    let mut candidate = Belt::<2>::new(CONTEXT, program("flat"));
    for i in 0..4096 {
        let data = record(i);
        reference.append(&data).unwrap();
        candidate.append(&data).unwrap();
        assert_eq!(reference.root().size, candidate.archive().root().size);
        assert_eq!(reference.root().digest, candidate.archive().root().digest);
    }
}
