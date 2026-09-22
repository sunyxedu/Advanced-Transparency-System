use super::*;
const CONTEXT: [u8;32]=[0x43;32];
const MODES: [Mode;4]=[Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered];
const PROFILES: [(usize,usize);6]=[(2,0),(3,1),(3,2),(4,1),(4,2),(4,3)];
fn record(i: u64) -> Vec<u8> {
    if i%7==0 { return vec![]; }
    if i%5==0 { return b"repeated arbitrary record".to_vec(); }
    let mut out=i.to_be_bytes().to_vec(); out.extend(std::iter::repeat_n((31*i) as u8,(i%83) as usize)); out
}
fn unhex(s: &str) -> Vec<u8> { s.as_bytes().chunks_exact(2).map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(),16).unwrap()).collect() }

#[test]
fn guided_small_histories_round_trip_and_translate_after_archive_deletion() {
    for (radix,levels) in PROFILES {
        for mode in MODES {
            let mut belt=Belt::new(CONTEXT,radix,levels,mode);
            for i in 0..65 { belt.append(&record(i)).unwrap(); }
            let a=belt.into_archive(); let v=GuidedVerifier::new(CONTEXT,radix,levels,mode); let generic=a.verifier();
            let roots: Vec<_>=(0..=65).map(|n| a.checkpoint(n).unwrap()).collect();
            let mut proofs=Vec::new();
            for n in 1..=65 {
                for m in 0..=n {
                    let p=a.guided_consistency(m,n).unwrap(); let old=a.consistency(m,n).unwrap();
                    assert_eq!(p.digests,old.cut.iter().map(|x| x.digest).collect::<Vec<_>>());
                    let bytes=p.encode(); assert_eq!(bytes.len(),p.logical_bytes());
                    let decoded=GuidedProof::decode(&bytes,n as usize).unwrap();
                    assert_eq!(decoded.encode(),bytes);
                    if m>0 && m<n {
                        let (translated,work)=v.translate(m,n,&decoded).unwrap();
                        assert_eq!(translated.cut,old.cut); assert_eq!(translated.old,old.old); assert_eq!(translated.new,old.new);
                        assert_eq!(work.flags_consumed,p.flags_emitted);
                        assert_eq!(work.refinement_splits,p.refinement_splits);
                        generic.consistency(roots[m as usize],roots[n as usize],&translated).unwrap();
                    }
                    proofs.push((m,n,decoded));
                }
            }
            drop(a);
            for (m,n,p) in proofs { v.consistency(roots[m as usize],roots[n as usize],&p).unwrap(); }
        }
    }
}

#[test]
fn guided_large_arithmetic_plans_match_independent_python_shapes() {
    let fixtures: serde_json::Value=serde_json::from_str(include_str!("../fixtures/plans.json")).unwrap();
    for row in fixtures.as_array().unwrap() {
        let profile=Profile::new(row["radix"].as_u64().unwrap() as usize,row["levels"].as_u64().unwrap() as usize);
        let mode=MODES.into_iter().find(|m| m.name()==row["mode"].as_str().unwrap()).unwrap();
        let m=row["old"].as_u64().unwrap(); let n=row["new"].as_u64().unwrap();
        let cut: Vec<_>=row["cut"].as_array().unwrap().iter().map(|x| (x[0].as_u64().unwrap(),x[1].as_u64().unwrap())).collect();
        let plan=guided_plan(m,n,&profile,mode,cut.len(),&unhex(row["flags"].as_str().unwrap())).unwrap();
        assert_eq!(plan.intervals,cut); assert_eq!(plan.prefix as u64,row["prefix"].as_u64().unwrap());
        for (ops,name) in [(&plan.old,"old_ops"),(&plan.new,"new_ops")] {
            assert_eq!(*ops,row[name].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u8).collect::<Vec<_>>());
        }
        assert_eq!(plan.work.flags_consumed as u64,row["flags_consumed"].as_u64().unwrap());
        assert_eq!(plan.work.refinement_splits as u64,row["refinement_splits"].as_u64().unwrap());
        assert!(plan.work.nodes<=4*cut.len()-2);
    }
}

#[test]
fn guided_larger_roots_and_malformed_frames_are_checked() {
    for (radix,levels) in PROFILES {
        for mode in MODES {
            let mut belt=Belt::new(CONTEXT,radix,levels,mode);
            for i in 0..4097 { belt.append(&record(i)).unwrap(); }
            let a=belt.archive(); let v=GuidedVerifier::new(CONTEXT,radix,levels,mode);
            for n in [127,128,129,255,256,257,1023,1024,1025,4095,4096,4097] {
                for m in [0,n/2,n-1,n] { v.consistency(a.checkpoint(m).unwrap(),a.checkpoint(n).unwrap(),&a.guided_consistency(m,n).unwrap()).unwrap(); }
            }
            let old=a.checkpoint(73).unwrap(); let new=a.checkpoint(129).unwrap(); let p=a.guided_consistency(73,129).unwrap();
            let bytes=p.encode();
            for length in 0..bytes.len() {
                if let Ok(decoded)=GuidedProof::decode(&bytes[..length],129) { assert!(v.consistency(old,new,&decoded).is_err()); }
            }
            assert!(GuidedProof::decode(&bytes,p.digests.len()-1).is_err());
            assert!(GuidedProof::decode(&u64::MAX.to_be_bytes(),usize::MAX).is_err());
            let mut bad=p.clone(); bad.flags.push(0); assert!(v.consistency(old,new,&bad).is_err());
            for i in 0..p.digests.len() {
                let mut bad=p.clone(); bad.digests[i][0]^=1; assert!(v.consistency(old,new,&bad).is_err());
            }
            for i in 0..8*p.flags.len() {
                let mut bad=p.clone(); bad.flags[i/8]^=1<<(7-i%8);
                if v.consistency(old,new,&bad).is_ok() {
                    let (translated,_)=v.translate(old.size,new.size,&bad).unwrap();
                    a.verifier().consistency(old,new,&translated).unwrap();
                }
            }
            let mut instrumented=p.clone(); instrumented.flags_emitted=usize::MAX; instrumented.refinement_splits=usize::MAX;
            v.consistency(old,new,&instrumented).unwrap();
            for wrong in [GuidedVerifier::new([0;32],radix,levels,mode),GuidedVerifier::new(CONTEXT,radix,levels+1,mode),
                GuidedVerifier::new(CONTEXT,radix,levels,if mode==Mode::Flat { Mode::Nested } else { Mode::Flat })] {
                assert!(wrong.consistency(old,new,&p).is_err());
            }
            assert!(v.consistency(new,old,&p).is_err());
            let mut changed=old; changed.digest[0]^=1;
            assert!(v.consistency(old,changed,&GuidedProof::default()).is_err());
            let mut empty=a.checkpoint(0).unwrap(); empty.digest[0]^=1;
            assert!(v.consistency(empty,new,&GuidedProof::default()).is_err());
            assert!(guided_plan(CAPACITY-1,CAPACITY,&Profile::new(radix,levels),mode,2,&[0]).is_err());
        }
    }
    for flag in 0..=255u8 {
        assert_eq!(guided_plan(8,9,&Profile::new(2,0),Mode::Flat,2,&[flag]).is_ok(),flag==128);
    }
}

#[test]
fn shared_different_shapes_cannot_open_conflicting_records() {
    let mut a=Belt::new(CONTEXT,2,0,Mode::Flat); let mut b=Belt::new(CONTEXT,2,0,Mode::Flat);
    for _ in 0..9 { a.append(b"A").unwrap(); b.append(b"B").unwrap(); }
    let a=a.archive(); let b=b.archive();
    let old_root=a.roots[7]; let old_left=a.summary(a.children(old_root)[0]);
    let new_prefix=b.children(b.roots[8])[0]; let new_right=b.summary(b.children(new_prefix)[1]);
    assert_eq!((old_left.size,new_right.size),(6,4));
    let shared=Summary::join(&[old_left,Summary { size:2,..new_right }]).unwrap();
    let suffix=b.summary(b.children(b.roots[8])[1]);
    let old=shared.wrap(&CONTEXT,2,0,Mode::Flat).unwrap();
    let new=Summary::join(&[shared,suffix]).unwrap().wrap(&CONTEXT,2,0,Mode::Flat).unwrap();
    let proof=GuidedProof { digests:vec![shared.digest,suffix.digest],flags:vec![128],..GuidedProof::default() };
    let mut old_opening=a.inclusion(8,4).unwrap();
    old_opening.steps.last_mut().unwrap().siblings[0]=Summary { size:2,..new_right };
    let mut new_opening=b.inclusion(9,4).unwrap(); let len=new_opening.steps.len();
    new_opening.steps[len-2].siblings[0]=Summary { size:4,..old_left };
    GuidedVerifier::new(CONTEXT,2,0,Mode::Flat).consistency(old,new,&proof).unwrap();
    a.verifier().inclusion(old,4,b"A",&old_opening).unwrap();
    assert!(a.verifier().inclusion(new,4,b"B",&new_opening).is_err());
}
