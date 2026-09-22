use super::*;
use std::collections::BTreeMap;

const CONTEXT: [u8; 32] = [0x43; 32];
const MODES: [Mode; 4] = [Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered];
const PROFILES: [(usize,usize); 6] = [(2,0),(3,1),(3,2),(4,1),(4,2),(4,3)];
fn record(i: u64) -> Vec<u8> {
    if i % 7 == 0 { return vec![]; }
    if i % 5 == 0 { return b"repeated arbitrary record".to_vec(); }
    let mut data = i.to_be_bytes().to_vec();
    data.extend(std::iter::repeat_n((31*i) as u8,(i%83) as usize)); data
}
fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

#[test]
fn all_profiles_match_independent_roots_paths_cuts_and_emitted_counts() {
    let fixtures: serde_json::Value = serde_json::from_str(include_str!("../fixtures/roots.json")).unwrap();
    for profile in fixtures.as_array().unwrap() {
        let radix = profile["low_radix"].as_u64().unwrap() as usize;
        let levels = profile["low_levels"].as_u64().unwrap() as usize;
        let mode = MODES.into_iter().find(|x| x.name()==profile["mode"].as_str().unwrap()).unwrap();
        let mut belt = Belt::new(CONTEXT,radix,levels,mode);
        let verifier = Verifier::new(CONTEXT,radix,levels,mode);
        for row in profile["roots"].as_array().unwrap() {
            let n = row["size"].as_u64().unwrap();
            while belt.archive().len() < n { belt.append(&record(belt.archive().len())).unwrap(); }
            let a = belt.archive();
            assert_eq!(hex(&a.root().digest),row["digest"].as_str().unwrap(),"b={radix},L={levels},{mode:?},n={n}");
            assert_eq!(a.checkpoint(n).unwrap(),a.root());
            for path in row["paths"].as_array().unwrap() {
                let i = path["index"].as_u64().unwrap(); let p = a.inclusion(n,i).unwrap();
                assert_eq!(p.siblings() as u64,path["siblings"].as_u64().unwrap());
                assert_eq!(p.steps.len() as u64,path["branches"].as_u64().unwrap());
                assert_eq!(p.branch_blocks() as u64,path["blocks"].as_u64().unwrap());
                verifier.inclusion(a.root(),i,&record(i),&p).unwrap();
            }
            for history in row["histories"].as_array().unwrap() {
                let m = history["old"].as_u64().unwrap(); let p = a.consistency(m,n).unwrap();
                assert_eq!(p.cut.len() as u64,history["cut"].as_u64().unwrap(),"b={radix},L={levels},{mode:?},m={m},n={n}");
                verifier.consistency(a.checkpoint(m).unwrap(),a.root(),&p).unwrap();
            }
        }
        let stream = &profile["stream"];
        let n = stream["n"].as_u64().unwrap();
        while belt.archive().len() < n { belt.append(&record(belt.archive().len())).unwrap(); }
        let a = belt.archive();
        for (i,arity) in [0,2,3,4].into_iter().enumerate() {
            assert_eq!(a.node_counts()[i] as u64,stream["emitted_node_counts"][arity.to_string()].as_u64().unwrap_or(0));
        }
        assert_eq!(a.retained_payload_bytes() as u64,stream["emitted_packed_payload_bytes"].as_u64().unwrap());
        assert_eq!(a.internal_blocks(),stream["branch_compression_blocks"].as_u64().unwrap());
        assert_eq!(belt.max_append_hashes(),stream["max_append_branch_hashes"].as_u64().unwrap());
        assert_eq!(belt.max_append_blocks(),stream["max_append_branch_blocks"].as_u64().unwrap());
        assert_eq!(belt.max_stack_ops(),stream["max_stack_ops"].as_u64().unwrap());
    }
}

#[test]
fn every_small_query_verifies_after_deleting_the_archive() {
    for (radix,levels) in PROFILES {
        for mode in MODES {
            let mut belt = Belt::new(CONTEXT,radix,levels,mode);
            for i in 0..65 { belt.append(&record(i)).unwrap(); }
            let archive = belt.into_archive();
            let verifier = archive.verifier();
            let roots: Vec<_> = (0..=65).map(|n| archive.checkpoint(n).unwrap()).collect();
            let mut inclusions = Vec::new(); let mut histories = Vec::new();
            for n in 1..=65 {
                for i in 0..n { inclusions.push((n,i,archive.inclusion(n,i).unwrap())); }
                for m in 0..=n { histories.push((m,n,archive.consistency(m,n).unwrap())); }
            }
            drop(archive);
            for (n,i,p) in inclusions {
                verifier.inclusion(roots[n as usize],i,&record(i),&p).unwrap();
                assert!(verifier.inclusion(roots[n as usize],i,b"wrong record",&p).is_err());
            }
            for (m,n,p) in histories { verifier.consistency(roots[m as usize],roots[n as usize],&p).unwrap(); }
        }
    }
}

#[test]
fn fixed_prefix_calendar_matches_independent_integer_births() {
    fn expected(n: u64, radix: usize, levels: usize) -> Option<usize> {
        let mut width = 1u128; let mut previous = 1u128; let mut delay = 0u128;
        let mut result = None;
        for h in 1..=64 {
            width *= if h<=levels { radix as u128 } else { 2 };
            if h>1 { delay += previous; }
            if width+delay > CAPACITY as u128 { break; }
            if n as u128 >= width+delay && (n as u128-delay)%width == 0 {
                assert!(result.is_none()); result=Some(h);
            }
            previous = width/if h<=levels { radix as u128 } else { 2 };
        }
        result
    }
    for radix in 2..=4 {
        for levels in [0,1,2,3,4,8,20] {
            let profile = Profile::new(radix,levels);
            for n in 1..=100_000 { assert_eq!(profile.event(n),expected(n,radix,levels),"b={radix},L={levels},n={n}"); }
            let mut state = 20260922u64;
            for _ in 0..4096 {
                state ^= state<<13; state ^= state>>7; state ^= state<<17;
                let n = 1+state%CAPACITY;
                assert_eq!(profile.event(n),expected(n,radix,levels));
            }
            for h in 1..64 {
                let Some(birth) = profile.width(h).and_then(|w| w.checked_add(profile.delay(h).unwrap())) else { break; };
                if birth+1>CAPACITY { break; }
                for n in birth-1..=birth+1 { assert_eq!(profile.event(n),expected(n,radix,levels)); }
            }
        }
    }
}

#[test]
fn changed_context_configuration_lengths_and_proofs_are_rejected() {
    for (radix,levels) in PROFILES {
        let mut belt = Belt::new(CONTEXT,radix,levels,Mode::Buffered);
        for i in 0..257 { belt.append(&record(i)).unwrap(); }
        let a = belt.archive(); let v = a.verifier();
        let old = a.checkpoint(73).unwrap(); let new = a.root();
        let good = a.consistency(73,257).unwrap(); let inc = a.inclusion(257,17).unwrap();
        for i in 0..good.cut.len() {
            for mutation in 0..4 {
                let mut bad = good.clone();
                match mutation {
                    0 => bad.cut[i].digest[0] ^= 1, 1 => bad.cut[i].size=0,
                    2 => bad.cut[i].size+=1, _ => bad.cut[i].size=u64::MAX,
                }
                assert!(v.consistency(old,new,&bad).is_err());
            }
        }
        for side in 0..2 {
            let length = if side==0 { good.old.len() } else { good.new.len() };
            for i in 0..length {
                let mut bad = good.clone();
                if side==0 { bad.old[i]=1; } else { bad.new[i]=1; }
                assert!(v.consistency(old,new,&bad).is_err());
            }
        }
        for i in 0..inc.steps.len() {
            let mut bad = inc.clone(); bad.steps[i].slot=4;
            assert!(v.inclusion(new,17,&record(17),&bad).is_err());
            for j in 0..inc.steps[i].siblings.len() {
                let mut bad = inc.clone(); bad.steps[i].siblings[j].digest[0]^=1;
                assert!(v.inclusion(new,17,&record(17),&bad).is_err());
            }
        }
        for wrong in [Verifier::new([0x44;32],radix,levels,Mode::Buffered),
                      Verifier::new(CONTEXT,radix,levels+1,Mode::Buffered),
                      Verifier::new(CONTEXT,radix,levels,Mode::Flat),
                      Verifier::new(CONTEXT,if radix==4 { 2 } else { 4 },levels,Mode::Buffered)] {
            assert!(wrong.inclusion(new,17,&record(17),&inc).is_err());
            assert!(wrong.consistency(old,new,&good).is_err());
        }
        assert!(v.inclusion(new,18,&record(17),&inc).is_err());
        assert!(v.consistency(new,old,&good).is_err());
        let mut bad = old; bad.digest[0]^=1;
        assert!(v.consistency(old,bad,&ConsistencyProof::default()).is_err());
        let mut empty = a.checkpoint(0).unwrap(); empty.digest[0]^=1;
        assert!(v.consistency(empty,new,&ConsistencyProof::default()).is_err());
        assert!(a.checkpoint(258).is_err()); assert!(a.inclusion(257,257).is_err());
        assert!(a.consistency(257,256).is_err());
    }
    assert_eq!(Archive::node_bytes(),[48,72,80,88]);
}

#[test]
fn total_size_is_part_of_the_commitment() {
    let a = Summary::leaf(&CONTEXT,b"A"); let b = Summary::leaf(&CONTEXT,b"B");
    let x = Summary::join(&[a,Summary { size:3,..b }]).unwrap();
    let y = Summary::join(&[a,Summary { size:4,..b }]).unwrap();
    assert_eq!(x.digest,y.digest); assert_ne!(x,y);
    assert_ne!(x.wrap(&CONTEXT,2,0,Mode::Flat).unwrap(),y.wrap(&CONTEXT,2,0,Mode::Flat).unwrap());
    assert!(Summary::join(&[a,Summary { size:CAPACITY,..b }]).is_err());
}

#[test]
fn malformed_root_size_family_does_not_equivocate_at_a_position() {
    let records: [&[u8];4] = [b"A",b"B",b"C",b"D"];
    let [a,b,c,d] = records.map(|r| Summary::leaf(&CONTEXT,r));
    let ab = Summary::join(&[a,b]).unwrap(); let cd = Summary::join(&[c,d]).unwrap();
    let raw = Summary::join(&[ab,cd]).unwrap();
    let paths = [[(0,b),(0,cd)],[(1,a),(0,cd)],[(0,d),(1,ab)],[(1,c),(1,ab)]];
    let v = Verifier::new(CONTEXT,2,0,Mode::Flat);
    for declared in 2..10 {
        let cp = Summary { size:declared,..raw }.wrap(&CONTEXT,2,0,Mode::Flat).unwrap();
        let mut answers = BTreeMap::new();
        for (which,path) in paths.iter().enumerate() {
            for x in 1..=declared {
                for y in 1..=declared {
                    let mut position = 0;
                    let steps = path.iter().zip([x,y]).map(|(&(slot,node),size)| {
                        if slot==1 { position+=size; }
                        PathStep { slot,siblings:vec![Summary { size,..node }] }
                    }).collect();
                    if v.inclusion(cp,position,records[which],&InclusionProof { steps }).is_ok() {
                        if let Some(previous) = answers.insert(position,which) { assert_eq!(previous,which); }
                    }
                }
            }
        }
    }
}
