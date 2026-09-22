use super::*;
use std::sync::Arc;

const CONTEXT: [u8; 32] = [0x43; 32];
const MODES: [Mode; 4] = [Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered];
fn record(i: u64) -> Vec<u8> {
    if i % 7 == 0 { return vec![]; }
    if i % 5 == 0 { return b"repeated arbitrary record".to_vec(); }
    let mut data = i.to_be_bytes().to_vec();
    data.extend(std::iter::repeat_n((31*i) as u8,(i%83) as usize));
    data
}
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

#[test]
fn all_profiles_match_independent_python_roots_paths_and_cuts() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!("../fixtures/roots.json")).unwrap();
    for profile in fixtures.as_array().unwrap() {
        let levels = profile["ternary_levels"].as_u64().unwrap() as usize;
        let mode = MODES.into_iter().find(|x| x.name() == profile["mode"].as_str().unwrap()).unwrap();
        let mut belt = Belt::new(CONTEXT,levels,mode);
        let verifier = Verifier::new(CONTEXT);
        for row in profile["roots"].as_array().unwrap() {
            let n = row["size"].as_u64().unwrap();
            while belt.archive().len() < n { belt.append(&record(belt.archive().len())).unwrap(); }
            let a = belt.archive();
            assert_eq!(hex(&a.root().digest),row["digest"].as_str().unwrap(),"L={levels}, {mode:?}, n={n}");
            if n == 0 { continue; }
            for path in row["paths"].as_array().unwrap() {
                let i = path["index"].as_u64().unwrap();
                let p = a.inclusion(n,i).unwrap();
                assert_eq!(p.siblings() as u64,path["siblings"].as_u64().unwrap());
                assert_eq!(p.steps.len() as u64,path["branches"].as_u64().unwrap());
                verifier.inclusion(a.root(),i,&record(i),&p).unwrap();
            }
            for history in row["histories"].as_array().unwrap() {
                let m = history["old"].as_u64().unwrap();
                let p = a.consistency(m,n).unwrap();
                assert_eq!(p.cut.len() as u64,history["cut"].as_u64().unwrap(),"L={levels}, {mode:?}, m={m}, n={n}");
                verifier.consistency(a.checkpoint(m).unwrap(),a.root(),&p).unwrap();
            }
        }
    }
}

#[test]
fn all_small_historical_queries_verify_after_archive_is_dropped() {
    let verifier = Verifier::new(CONTEXT);
    for levels in 0..5 {
        for mode in MODES {
            let mut belt = Belt::new(CONTEXT,levels,mode);
            for i in 0..129 { belt.append(&record(i)).unwrap(); }
            let archive = belt.into_archive(); // The append manager is gone.
            let roots: Vec<_> = (0..=129).map(|n| archive.checkpoint(n).unwrap()).collect();
            let mut inclusions = Vec::new();
            let mut histories = Vec::new();
            for n in 1..=129 {
                for i in 0..n { inclusions.push((n,i,archive.inclusion(n,i).unwrap())); }
                for m in 0..=n { histories.push((m,n,archive.consistency(m,n).unwrap())); }
            }
            drop(archive);
            for (n,i,p) in inclusions {
                verifier.inclusion(roots[n as usize],i,&record(i),&p).unwrap();
                assert!(verifier.inclusion(roots[n as usize],i,b"wrong record",&p).is_err());
            }
            for (m,n,p) in histories {
                verifier.consistency(roots[m as usize],roots[n as usize],&p).unwrap();
            }
        }
    }
}

#[test]
fn binary_controls_preserve_frozen_native_roots() {
    use ats_delayed_radix_experiment as prior;
    for mode in [Mode::Flat,Mode::Nested,Mode::Nested8] {
        let program = Arc::new(match mode { Mode::Flat => prior::Program::flat(128),
            Mode::Nested => prior::Program::new(128), _ => prior::Program::with_flat_prefix(128,8) });
        let mut old = prior::Belt::<2>::new(CONTEXT,program);
        let mut new = Belt::new(CONTEXT,0,mode);
        for i in 0..8192 {
            old.append(&record(i)).unwrap(); new.append(&record(i)).unwrap();
            assert_eq!(old.archive().root(),new.archive().root());
            assert_eq!(old.archive().internal_hashes(),new.archive().internal_hashes());
        }
    }
}

#[test]
fn buffered_last_input_replacement_hashes_only_the_root() {
    use crate::program::Stack;
    let program = Program::buffered(128);
    assert!(program.max_joins() <= 6);
    let mut stack = Stack::default();
    let mut log = Archive::new(CONTEXT);
    for n in 1..=128 {
        let leaf = log.leaf(&record(n));
        stack.append(&program,&mut log,leaf);
        for repeat in 0..3 {
            let leaf = log.leaf(&record(1000*n+repeat));
            let before = log.internal_hashes();
            stack.truncate(n as usize-1);
            stack.append(&program,&mut log,leaf);
            assert_eq!(log.internal_hashes()-before,u64::from(n>1),"n={n}");
        }
    }
}

#[test]
fn fixed_prefix_calendar_matches_all_integer_birth_residues() {
    fn expected(n: u64, levels: usize) -> Option<usize> {
        let mut width = 1u128;
        let mut previous = 1u128;
        let mut delay = 0u128;
        let mut result = None;
        for h in 1..=64 {
            width *= if h <= levels { 3 } else { 2 };
            if h > 1 { delay += previous; }
            if width+delay > CAPACITY as u128 { break; }
            if n as u128 >= width+delay && (n as u128-delay) % width == 0 {
                assert!(result.is_none()); result=Some(h);
            }
            previous=width / if h <= levels { 3 } else { 2 };
        }
        result
    }
    for levels in [0,1,2,3,4,8,20] {
        let profile = Profile::new(levels);
        for n in 1..=200_000 { assert_eq!(profile.event(n),expected(n,levels),"L={levels},n={n}"); }
        let mut state = 20260922u64;
        for _ in 0..4096 {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17;
            let n = 1+state%CAPACITY;
            assert_eq!(profile.event(n),expected(n,levels),"L={levels},n={n}");
        }
        for h in 1..64 {
            let Some(birth) = profile.width(h).and_then(|x| x.checked_add(profile.delay(h).unwrap())) else { break; };
            if birth+1 > CAPACITY { break; }
            for n in birth-1..=birth+1 { assert_eq!(profile.event(n),expected(n,levels)); }
        }
    }
}

#[test]
fn changed_records_contexts_endpoints_and_transcripts_are_rejected() {
    let mut belt = Belt::new(CONTEXT,1,Mode::Buffered);
    for i in 0..257 { belt.append(&record(i)).unwrap(); }
    let a = belt.archive();
    let old = a.checkpoint(73).unwrap(); let new = a.root();
    let good = a.consistency(73,257).unwrap();
    let inc = a.inclusion(257,17).unwrap();
    let v = Verifier::new(CONTEXT);
    for i in 0..good.cut.len() {
        let mut bad = good.clone(); bad.cut[i].digest[0] ^= 1;
        assert!(v.consistency(old,new,&bad).is_err());
        let mut bad = good.clone(); bad.cut[i].size = 0;
        assert!(v.consistency(old,new,&bad).is_err());
    }
    for i in 0..good.old.len() {
        let mut bad = good.clone(); bad.old[i] = 1;
        assert!(v.consistency(old,new,&bad).is_err());
    }
    for i in 0..good.new.len() {
        let mut bad = good.clone(); bad.new[i] = 4;
        assert!(v.consistency(old,new,&bad).is_err());
    }
    for i in 0..inc.steps.len() {
        let mut bad = inc.clone(); bad.steps[i].slot = 3;
        assert!(v.inclusion(new,17,&record(17),&bad).is_err());
        for j in 0..inc.steps[i].siblings.len() {
            let mut bad = inc.clone(); bad.steps[i].siblings[j].digest[0] ^= 1;
            assert!(v.inclusion(new,17,&record(17),&bad).is_err());
        }
    }
    assert!(v.inclusion(new,18,&record(17),&inc).is_err());
    assert!(v.consistency(new,old,&good).is_err());
    assert!(Verifier::new([0x44;32]).inclusion(new,17,&record(17),&inc).is_err());
    assert!(Verifier::new([0x44;32]).consistency(old,new,&good).is_err());
    let mut conflicting = old; conflicting.digest[0] ^= 1;
    assert!(v.consistency(old,conflicting,&ConsistencyProof::default()).is_err());
    let mut empty = Summary::empty(&CONTEXT); empty.digest[0] ^= 1;
    assert!(v.consistency(empty,new,&ConsistencyProof::default()).is_err());
    let mut overflow = good.clone(); overflow.cut[0].size = u64::MAX;
    assert!(v.consistency(old,new,&overflow).is_err());
    assert!(a.checkpoint(258).is_err()); assert!(a.inclusion(257,257).is_err());
    assert!(a.consistency(257,256).is_err());
    assert_eq!(Archive::node_bytes(),[48,72,80]);
}
