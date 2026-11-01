use super::*;

fn key(i: usize) -> Hash { Sha256::digest((i as u64).to_be_bytes()).into() }
fn event(i: usize, label: usize) -> Event { Event { key:key(label),record:key(i+100_000) } }
fn context(a: u8) -> TemporalContext { TemporalContext { log_id:[0x61;32],arity_log:a,failure_bits:128 } }
fn fixture(reference: TemporalRef, draw: SharedSeedDraw) -> Option<SharedSeedCoefficient> {
    let (phase,attempt,index) = match draw { SharedSeedDraw::Primary { attempt } => (0,attempt,0),SharedSeedDraw::Secondary { attempt,index } => (1,attempt,index) };
    let (tag,part) = match reference.kind { TemporalKind::Leaf => (0,0),TemporalKind::Prefix(i) => (1,i),TemporalKind::Suffix(i) => (2,i) };
    let mut h = Sha256::new(); h.update(b"temporal deterministic fixture, not validated randomness");
    for n in [reference.height as usize,reference.start,tag,part as usize,phase,attempt,index] { h.update((n as u64).to_be_bytes()); }
    let raw: Hash = h.finalize().into(); let mut a = std::array::from_fn(|i| u64::from_le_bytes(raw[8*i..8*i+8].try_into().unwrap()));
    a[0] |= 1; Some(a)
}

fn build(ctx: TemporalContext, events: &[Event]) -> (TemporalArchive,TemporalAudit,Vec<Vec<SharedSeedRecipe>>) {
    let mut archive = TemporalArchive::new(ctx).unwrap(); let mut audit = TemporalAudit::new(ctx).unwrap(); let mut packets = Vec::new();
    for &own in events {
        let (cp,recipes) = archive.append(own,fixture).unwrap();
        assert_eq!(audit.append(own,&recipes,cp).unwrap(),cp);
        assert_eq!(archive.recipes(cp.count).unwrap(),recipes); packets.push(recipes);
    }
    assert_eq!(archive.work().tables,audit.accepted_tables());
    assert_eq!(archive.work().source_row_visits,audit.source_row_visits());
    (archive,audit,packets)
}

#[test]
fn temporal_original_queries_histories_extensions_and_independent_replay() {
    let mut kinds = [0usize;4];
    for a in 1..=4 { for pattern in 0..3 {
        let ctx = context(a);
        let events: Vec<_> = (0..129).map(|i| event(i,match pattern { 0 => 0,1 => i,_ => i%9 })).collect();
        let (archive,audit,_) = build(ctx,&events);
        let r = 1usize << a; let mut child = 1; let mut tables = 0; let mut mass = 0u128;
        while child <= events.len() {
            let full = events.len()/(r*child); let q = (events.len()/child)%r;
            tables += full*(2*r-1)+q;
            mass += (child as u128)*(full*r*r+q*(q+1)/2) as u128; child *= r;
        }
        assert_eq!(archive.work().tables,tables); assert_eq!(audit.source_row_visits(),mass);
        let cuts = [0,1,2,3,7,8,16,31,32,64,65,128,129];
        for count in cuts {
            let cp = archive.checkpoint(count).unwrap();
            for label in [0,1,3,7,8,9,30,64,100,128,129,999] {
                let q = key(label); let (proof,work) = archive.history(count,q).unwrap();
                let actual: Vec<_> = events[..count].iter().enumerate().filter(|(_,e)| e.key == q)
                    .map(|(position,e)| Occurrence { position,record:e.record }).collect();
                assert_eq!(proof.occurrences,actual); assert!(verify_temporal_history(ctx,cp,q,&proof));
                let head = verify_temporal_latest(ctx,cp,q,&proof.latest).unwrap();
                assert_eq!(head.map(|h| h.last),actual.last().copied());
                assert!(work.posting_probes <= (usize::BITS-count.leading_zeros()) as usize+1);
                for piece in &proof.latest.exclusions { kinds[match piece {
                    TemporalExclusion::Leaf(_) => 0,TemporalExclusion::Small(_) => 1,
                    TemporalExclusion::Large { owner:None,.. } => 2,_ => 3,
                }] += 1; }
                let mut bad = proof.clone(); bad.occurrences.push(Occurrence { position:count,record:[0;32] });
                assert!(!verify_temporal_history(ctx,cp,q,&bad));
                if count > 0 {
                    let mut other = ctx; other.log_id[0] ^= 1;
                    assert!(verify_temporal_latest(other,cp,q,&proof.latest).is_none());
                }
                if !proof.latest.exclusions.is_empty() {
                    let mut bad = proof.latest.clone(); bad.exclusions.pop();
                    assert!(verify_temporal_latest(ctx,cp,q,&bad).is_none());
                    let mut bad = proof.latest.clone();
                    match &mut bad.exclusions[0] {
                        TemporalExclusion::Leaf(p) => p.record.event.key = q,
                        TemporalExclusion::Small(p)|TemporalExclusion::Large { table:p,.. } => p.birth.manifest[0] ^= 1,
                    }
                    assert!(verify_temporal_latest(ctx,cp,q,&bad).is_none());
                }
                if proof.latest.head.is_some() {
                    let mut bad = proof.latest.clone(); bad.head.as_mut().unwrap().record.count += 1;
                    assert!(verify_temporal_latest(ctx,cp,q,&bad).is_none());
                }
            }
            for old in cuts.into_iter().filter(|&n| n <= count) {
                let proof = archive.extension(old,count).unwrap();
                assert!(verify_temporal_extension(ctx,archive.checkpoint(old).unwrap(),cp,&proof));
                let mut bad = proof.clone(); bad.push([0;32]);
                assert!(!verify_temporal_extension(ctx,archive.checkpoint(old).unwrap(),cp,&bad));
            }
            if count > 0 { for p in [0,count/2,count-1] {
                let source = archive.source_proof(count,p).unwrap(); assert!(verify_temporal_source(ctx,cp,&source));
                assert_eq!(source.record.event,events[p]);
            } }
        }
    } }
    assert!(kinds.iter().all(|&v| v > 0),"{kinds:?}");
}

#[test]
fn temporal_old_proofs_ignore_future_tail_and_failures_poison_publication() {
    let ctx = context(2); let prefix: Vec<_> = (0..8).map(|i| event(i,i%3)).collect();
    let (mut archive,_,_) = build(ctx,&prefix);
    let saved: Vec<_> = (0..=8).map(|n| archive.latest(n,key(0)).unwrap().0).collect();
    for i in 8..1025 { archive.append(event(i,0),fixture).unwrap(); }
    for (n,proof) in saved.into_iter().enumerate() {
        let (new,work) = archive.latest(n,key(0)).unwrap(); assert_eq!(proof,new);
        assert!(work.posting_probes <= (usize::BITS-n.leading_zeros()) as usize+1);
        assert!(verify_temporal_latest(ctx,archive.checkpoint(n).unwrap(),key(0),&new).is_some());
    }
    for mode in 0..3 {
        let rows: Vec<_> = (0..7).map(|i| Event { key:{ let mut k=[0;32];k[0]=i;k },record:key(i as usize) }).collect();
        let (mut archive,_,_) = build(context(1),&rows);
        let cp = archive.current().unwrap(); let saved = archive.latest(7,[0;32]).unwrap().0;
        let pending = Event { key:{ let mut k=[0;32];k[0]=7;k },record:key(7) };
        if mode == 2 {
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| archive.append(pending,|_,_| panic!("controlled sampler unwind")))).is_err());
        } else {
            let error = archive.append(pending,|_,_| if mode == 0 { None } else { Some([1,0,0,0]) }).unwrap_err();
            assert_eq!(error,TemporalError::Table(if mode == 0 { SharedSeedError::Coefficient } else { SharedSeedError::PrimaryLimit }));
        }
        assert!(archive.failed()); assert_eq!(archive.len(),7); assert_eq!(archive.checkpoint(7).unwrap(),cp);
        assert!(archive.current().is_err()); assert!(archive.append(pending,fixture).is_err());
        assert_eq!(archive.latest(7,[0;32]).unwrap().0,saved);
        assert!(verify_temporal_latest(context(1),cp,[0;32],&saved).is_some());
    }
}

#[test]
fn temporal_replay_requires_owned_events_and_exact_recipes() {
    let ctx = context(2); let events: Vec<_> = (0..8).map(|i| event(i,i)).collect();
    let (archive,_,packets) = build(ctx,&events);
    for mode in 0..6 {
        let mut audit = TemporalAudit::new(ctx).unwrap();
        for i in 0..7 { audit.append(events[i],&packets[i],archive.checkpoint(i+1).unwrap()).unwrap(); }
        let mut recipes = packets[7].clone(); let mut own = events[7]; let mut cp = archive.checkpoint(8).unwrap();
        match mode {
            0 => { recipes.pop(); },1 => recipes.push(SharedSeedRecipe::Small),
            2 => { let recipe = recipes.iter_mut().find(|r| matches!(r,SharedSeedRecipe::Large { .. })).unwrap();
                let SharedSeedRecipe::Large { primary,.. } = recipe else { unreachable!() }; *primary = [0;4]; },
            3 => own.key = key(999),4 => own.record = [0;32],_ => cp.root[0] ^= 1,
        }
        assert!(audit.append(own,&recipes,cp).is_err()); assert!(audit.current().is_err());
        assert!(audit.append(events[7],&packets[7],archive.checkpoint(8).unwrap()).is_err());
    }
}

#[test]
fn temporal_real_owner_outside_interval_is_rejected() {
    let ctx = context(2); let events: Vec<_> = (0..257).map(|i| event(i,if i == 7 { 0 } else { i })).collect();
    let (archive,_,_) = build(ctx,&events); let cp = archive.current().unwrap();
    let references = temporal_cover(2,1,events.len()).unwrap();
    let target = *references.iter().find(|r| r.bounds(2).is_some_and(|(b,e)| b <= 7 && 7 < e)).unwrap();
    let (begin,end) = target.bounds(2).unwrap(); let (born,offset) = target.manifest_slot(2).unwrap();
    let m = &archive.manifests[born]; let table = &m.tables[offset];
    let SharedSeedDescriptor::Large(root) = table.descriptor() else { panic!("large attack fixture") };
    let query = key(0); let evaluation = table.prove_evaluation(query).unwrap();
    let owner = events.iter().enumerate().find(|(p,e)| !(*p >= begin && *p < end) && e.key != query && table.evaluate(e.key) == table.evaluate(query)).unwrap().0;
    let owner_proof = archive.source_proof(cp.count,owner).unwrap();
    assert!(verify_temporal_source(ctx,cp,&owner_proof));
    assert!(verify_shared_seed_collision(archive.bound,root,query,events[owner].key,&evaluation));
    let bad = TemporalExclusion::Large { table:TemporalTableProof { birth:archive.source_proof(cp.count,born).unwrap(),
        descriptor:table.descriptor(),siblings:m.tree.open(offset).unwrap() },evaluation,owner:Some(owner_proof) };
    let mut pieces = Vec::new();
    for reference in references { pieces.push(if reference == target { bad.clone() }
        else { archive.exclude(cp.count,query,reference,&mut TemporalQueryWork::default()).unwrap() }); }
    let forged = TemporalLatestProof { head:Some(archive.source_proof(cp.count,0).unwrap()),exclusions:pieces };
    assert!(verify_temporal_latest(ctx,cp,query,&forged).is_none());
}

#[test]
fn temporal_unaudited_false_root_control_and_owned_replay_rejection() {
    let ctx = context(1); let events = [event(0,0),event(1,0)]; let (archive,_,packets) = build(ctx,&events);
    let references = temporal_births(1,2).unwrap(); let mut leaves = Vec::new(); let mut work = SharedSeedHashWork::default();
    let mut descriptors: Vec<_> = archive.manifests[1].tables.iter().map(SharedSeedTable::descriptor).collect();
    descriptors[0] = SharedSeedDescriptor::Small(vec![key(1)]);
    for (i,descriptor) in descriptors.iter().enumerate() { leaves.push(manifest_leaf(archive.bound,2,references.len(),i,references[i],descriptor,&mut work)); }
    let tree = Tree::new(archive.bound,MANIFEST,leaves,&mut work).unwrap(); let mut source = SourceArchive::new();
    source.append(&source_bytes(archive.bound,0,archive.events[0].record,archive.manifests[0].tree.root())).unwrap();
    let cp = source.append(&source_bytes(archive.bound,1,archive.events[1].record,tree.root())).unwrap().0;
    let cp = Checkpoint { count:cp.count,root:cp.root };
    let birth = TemporalSourceProof { position:1,record:archive.events[1].record,manifest:tree.root(),siblings:source.prove_inclusion(2,1).unwrap().hashes };
    let forged = TemporalLatestProof { head:None,exclusions:vec![TemporalExclusion::Small(TemporalTableProof {
        birth,descriptor:descriptors[0].clone(),siblings:tree.open(0).unwrap() })] };
    assert_eq!(verify_temporal_latest(ctx,cp,key(0),&forged),Some(None));
    assert!(verify_temporal_latest(ctx,archive.current().unwrap(),key(0),&forged).is_none());
    let mut audit = TemporalAudit::new(ctx).unwrap(); audit.append(events[0],&packets[0],archive.checkpoint(1).unwrap()).unwrap();
    assert!(audit.append(events[1],&packets[1],cp).is_err()); assert!(audit.current().is_err());
}
