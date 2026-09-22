use super::*;
const CONTEXT: [u8;32]=[0x43;32];
const MODES: [Mode;4]=[Mode::Flat,Mode::Nested,Mode::Nested8,Mode::Buffered];
const PROFILES: [(usize,usize);6]=[(2,0),(3,1),(3,2),(4,1),(4,2),(4,3)];
fn record(i: u64) -> Vec<u8> {
    if i%7==0 { return vec![]; }
    if i%5==0 { return b"repeated arbitrary record".to_vec(); }
    let mut out=i.to_be_bytes().to_vec(); out.extend(std::iter::repeat_n((31*i) as u8,(i%83) as usize)); out
}

#[test]
fn every_small_boundary_matches_actual_retained_tree_ancestors() {
    for (radix,levels) in PROFILES {
        for mode in MODES {
            let mut belt=Belt::new(CONTEXT,radix,levels,mode);
            for i in 0..257 { belt.append(&record(i)).unwrap(); }
            let a=belt.archive(); let p=GeometryProfile::new(radix,levels);
            for n in 2..=257 {
                for boundary in 1..n {
                    let mut id=a.roots[n as usize-1]; let mut start=0;
                    loop {
                        let children=a.children(id); let mut at=start; let mut selected=None;
                        for &child in children {
                            let end=at+a.summary(child).size;
                            if at<boundary && boundary<end { selected=Some((child,at)); break; }
                            at=end;
                        }
                        if let Some((child,at))=selected { id=child; start=at; }
                        else {
                            let want=Ancestor { start,end:start+a.summary(id).size,arity:children.len() };
                            assert_eq!(boundary_lca(n,boundary,&p,mode).unwrap(),want,"b={radix},L={levels},{mode:?},n={n},at={boundary}");
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn fused_and_boundary_proofs_reproduce_the_original_programs_and_verify_detached() {
    for (radix,levels) in PROFILES {
        for mode in MODES {
            let mut belt=Belt::new(CONTEXT,radix,levels,mode);
            for i in 0..65 { belt.append(&record(i)).unwrap(); }
            let a=belt.into_archive(); let v=BoundaryVerifier::new(CONTEXT,radix,levels,mode); let generic=a.verifier();
            let roots: Vec<_>=(0..=65).map(|n| a.checkpoint(n).unwrap()).collect(); let mut saved=Vec::new();
            for n in 1..=65 {
                for m in 0..=n {
                    let old=a.consistency(m,n).unwrap(); let fused=a.fused_consistency(m,n).unwrap(); let boundary=a.boundary_consistency(m,n).unwrap();
                    assert_eq!(fused.proof.cut,old.cut); assert_eq!(fused.proof.old,old.old); assert_eq!(fused.proof.new,old.new);
                    assert_eq!(fused.proof.refinement_splits,old.refinement_splits); assert_eq!(boundary.cut,old.cut);
                    let prefix=old.old.iter().filter(|&&op| op==0).count();
                    assert_eq!(fused.summary_reads,2*old.refinement_splits+old.cut.len()+prefix);
                    assert_eq!(fused.closing_operations,old.old.len()+old.new.len());
                    let wire=boundary.encode(); assert_eq!(wire.len(),boundary.logical_bytes());
                    let decoded=BoundaryProof::decode(&wire,n as usize).unwrap(); assert_eq!(decoded.encode(),wire);
                    if 0<m && m<n {
                        let translated=v.translate(m,n,&decoded).unwrap();
                        assert_eq!(translated.old,old.old); assert_eq!(translated.new,old.new);
                        generic.consistency(roots[m as usize],roots[n as usize],&translated).unwrap();
                    }
                    saved.push((m,n,fused,decoded));
                }
            }
            drop(a);
            for (m,n,fused,boundary) in saved {
                generic.consistency(roots[m as usize],roots[n as usize],&fused.proof).unwrap();
                let (x,y)=v.consistency(roots[m as usize],roots[n as usize],&boundary).unwrap();
                if !boundary.cut.is_empty() { assert_eq!(y.lca_calls,boundary.cut.len()-1); assert!(x.reductions+y.reductions<=2*boundary.cut.len()-2); }
            }
        }
    }
}

#[test]
fn full_capacity_cuts_match_frozen_independent_python_closing_programs() {
    let fixtures: serde_json::Value=serde_json::from_str(include_str!("../../../guided_prefix/native/fixtures/plans.json")).unwrap();
    for row in fixtures.as_array().unwrap() {
        let radix=row["radix"].as_u64().unwrap() as usize; let levels=row["levels"].as_u64().unwrap() as usize;
        let mode=MODES.into_iter().find(|m| m.name()==row["mode"].as_str().unwrap()).unwrap();
        let m=row["old"].as_u64().unwrap(); let n=row["new"].as_u64().unwrap();
        let cut=row["cut"].as_array().unwrap().iter().map(|x| Summary { size:x[1].as_u64().unwrap()-x[0].as_u64().unwrap(),digest:[0;48] }).collect();
        let v=BoundaryVerifier::new(CONTEXT,radix,levels,mode); let translated=v.translate(m,n,&BoundaryProof { cut }).unwrap();
        for (ops,name) in [(&translated.old,"old_ops"),(&translated.new,"new_ops")] {
            assert_eq!(*ops,row[name].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u8).collect::<Vec<_>>());
        }
        assert!(v.geometry_allocated_bytes()<=size_of::<usize>()*(8+2*(levels+1)));
    }
}

#[test]
fn larger_real_hash_histories_and_malformed_proofs_are_checked() {
    for (radix,levels) in PROFILES {
        for mode in MODES {
            let mut belt=Belt::new(CONTEXT,radix,levels,mode);
            for i in 0..4097 { belt.append(&record(i)).unwrap(); }
            let a=belt.archive(); let v=BoundaryVerifier::new(CONTEXT,radix,levels,mode);
            for n in [127,128,129,255,256,257,1023,1024,1025,4095,4096,4097] {
                for m in [0,n/2,n-1,n] {
                    let boundary=a.boundary_consistency(m,n).unwrap(); let fused=a.fused_consistency(m,n).unwrap();
                    assert_eq!(boundary.cut,fused.proof.cut);
                    v.consistency(a.checkpoint(m).unwrap(),a.checkpoint(n).unwrap(),&boundary).unwrap();
                    a.verifier().consistency(a.checkpoint(m).unwrap(),a.checkpoint(n).unwrap(),&fused.proof).unwrap();
                }
            }
            let old=a.checkpoint(73).unwrap(); let new=a.checkpoint(129).unwrap(); let proof=a.boundary_consistency(73,129).unwrap();
            let wire=proof.encode();
            for end in 0..wire.len() { assert!(BoundaryProof::decode(&wire[..end],129).is_err()); }
            assert!(BoundaryProof::decode(&wire,proof.cut.len()-1).is_err());
            assert!(BoundaryProof::decode(&u64::MAX.to_be_bytes(),usize::MAX).is_err());
            for i in 0..proof.cut.len() {
                for mutation in 0..4 {
                    let mut bad=proof.clone();
                    match mutation { 0=>bad.cut[i].size=0,1=>bad.cut[i].size+=1,2=>bad.cut[i].size=u64::MAX,_=>bad.cut[i].digest[0]^=1 }
                    assert!(v.consistency(old,new,&bad).is_err());
                }
            }
            for i in 0..proof.cut.len()-1 {
                if proof.cut[i+1].size>1 {
                    let mut bad=proof.clone(); bad.cut[i].size+=1; bad.cut[i+1].size-=1;
                    assert!(v.consistency(old,new,&bad).is_err());
                }
            }
            for wrong in [BoundaryVerifier::new([0;32],radix,levels,mode),BoundaryVerifier::new(CONTEXT,radix,levels+1,mode),
                BoundaryVerifier::new(CONTEXT,radix,levels,if mode==Mode::Flat { Mode::Nested } else { Mode::Flat })] {
                assert!(wrong.consistency(old,new,&proof).is_err());
            }
            assert!(v.consistency(new,old,&proof).is_err());
            let mut changed=old; changed.digest[0]^=1;
            assert!(v.consistency(old,changed,&BoundaryProof::default()).is_err());
            let mut empty=a.checkpoint(0).unwrap(); empty.digest[0]^=1;
            assert!(v.consistency(empty,new,&BoundaryProof::default()).is_err());
        }
    }
}

#[test]
fn shared_size_pair_with_different_internal_splits_cannot_equivocate() {
    let mut a=Belt::new(CONTEXT,2,0,Mode::Flat); let mut b=Belt::new(CONTEXT,2,0,Mode::Flat);
    for _ in 0..9 { a.append(b"A").unwrap(); b.append(b"B").unwrap(); }
    let a=a.archive(); let b=b.archive();
    let old_left=a.summary(a.children(a.roots[7])[0]);
    let new_prefix=b.children(b.roots[8])[0]; let new_right=b.summary(b.children(new_prefix)[1]);
    let shared=Summary::join(&[old_left,Summary { size:2,..new_right }]).unwrap();
    let suffix=b.summary(b.children(b.roots[8])[1]);
    let old=shared.wrap(&CONTEXT,2,0,Mode::Flat).unwrap();
    let new=Summary::join(&[shared,suffix]).unwrap().wrap(&CONTEXT,2,0,Mode::Flat).unwrap();
    let proof=BoundaryProof { cut:vec![shared,suffix] };
    let mut op=a.inclusion(8,4).unwrap(); op.steps.last_mut().unwrap().siblings[0]=Summary { size:2,..new_right };
    let mut np=b.inclusion(9,4).unwrap(); let len=np.steps.len(); np.steps[len-2].siblings[0]=Summary { size:4,..old_left };
    BoundaryVerifier::new(CONTEXT,2,0,Mode::Flat).consistency(old,new,&proof).unwrap();
    a.verifier().inclusion(old,4,b"A",&op).unwrap(); assert!(a.verifier().inclusion(new,4,b"B",&np).is_err());
}
