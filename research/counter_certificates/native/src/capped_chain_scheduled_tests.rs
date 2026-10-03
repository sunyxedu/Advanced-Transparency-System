use super::*;
use crate::set_chain_oracle as oracle;
use std::collections::{BTreeMap,BTreeSet};
use std::panic::{catch_unwind,AssertUnwindSafe};

fn key(i:usize)->Hash {oracle::hash(&[b"capped-scheduled-key",&(i as u64).to_be_bytes()])}
fn event(i:usize,label:usize)->Event {Event{key:key(label),record:oracle::hash(&[b"capped-scheduled-record",&(i as u64).to_be_bytes()])}}
fn seed(i:Interval,t:usize)->Option<Hash> {Some(oracle::seed(i,t))}
fn releases(count:usize,audit:bool,disclose:bool)->Vec<Interval> {
    let mut out=Vec::new();
    for height in 1..usize::BITS {
        let mass=1usize << height; if mass>count {break;}
        let delay=if height==1 {1+usize::from(audit)} else if audit {3*mass/4+1} else if disclose {3*mass/4} else {mass/2+1};
        if let Some(end)=count.checked_sub(delay) {
            if end>=mass && end%mass==0 {out.push(Interval{start:end-mass,height});}
        }
    }
    out
}
fn check_controller(c:&Controller,w:CappedChronologyWork,count:usize,distinct:usize) {
    let m=c.memory(); let s=c.work.service;
    assert_eq!(w.intervals.jobs,s.jobs_started); assert_eq!(w.intervals.completed,s.jobs_completed);
    assert_eq!(w.plain_nodes,c.work.plain_completed);
    assert_eq!(m.pending_jobs+s.jobs_completed,s.jobs_started);
    assert_eq!(c.work.classified,count-count.count_ones() as usize);
    assert_eq!(c.work.full_classified+c.work.plain_classified,c.work.classified);
    assert_eq!(c.work.classification_pops,s.jobs_started+c.work.plain_completed);
    assert_eq!(m.pending_classifications+c.work.classification_pops,c.work.classified);
    assert_eq!(s.queue_pops,2*c.work.classification_pops);
    assert_eq!(s.queue_pushes,count+s.jobs_completed+c.work.plain_completed);
    assert_eq!(m.queued_entries,s.queue_pushes-s.queue_pops);
    assert!(s.peak_queue_len<=4); assert!(c.work.peak_classification_len<=2);
    assert!(m.queued_rows<=m.queued_mass); assert!(m.queued_mass<8*distinct);
    assert!(m.queued_row_capacity<=2*m.queued_rows); assert!(m.job_mass<2*distinct);
    assert!(m.job_heap_bytes<=10000*m.job_mass);
    assert_eq!(m.height_rows,count.ilog2() as usize+1); assert!(m.row_capacity<2*m.height_rows+1);
    assert!(s.level_items_at_growth<2*m.height_rows); assert!(m.pending_jobs<=m.height_rows);
    assert!(s.prepare_visits<=w.intervals.prepare_steps);
    assert!(s.finalize_visits<=w.intervals.prepare_steps+w.intervals.finalize_steps);
    for (height,level) in c.levels.iter().enumerate() {
        let flags=(c.preparing|c.finalizing)&(1usize << height);
        if let Some(job)=&level.job {assert_eq!(job.interval().height as usize,height);assert!(!job.complete());}
        else {assert_eq!(flags,0);}
        for front in level.queue.slots.iter().flatten() {
            if front.run.is_some() {assert!(1usize << front.interval.height<=distinct);}
        }
    }
}
fn query(p:&ScheduledCappedChainArchive,e:&CappedChainArchive,count:usize,k:Hash,source:&[Event])->CappedQueryProof {
    let expected:Vec<_>=source[..count].iter().enumerate().filter(|(_,v)|v.key==k)
        .map(|(position,v)|Occurrence{position,record:v.record}).collect();
    let (proof,values,work)=p.history(count,&k).unwrap();assert_eq!(values,expected);
    assert_eq!((proof.clone(),values.clone(),work),e.history(count,&k).unwrap());
    assert_eq!(p.latest(count,&k).unwrap(),e.latest(count,&k).unwrap());
    assert!(verify_capped_history(p.context(),p.checkpoint(count).unwrap(),&k,&proof,&values));
    for start in [0,count/2,count,count+1] {
        let absent=start<=count && values.last().is_none_or(|v|v.position<start);
        assert_eq!(verify_capped_suffix_absence(p.context(),p.checkpoint(count).unwrap(),&k,start,&proof),absent);
        if absent {assert_eq!(p.suffix_absence(count,&k,start).unwrap().0,proof);}
        else {assert!(p.suffix_absence(count,&k,start).is_err());}
    }
    proof
}

#[test]
fn scheduled_capped_closure_roots_original_proofs_and_linear_live_mass() {
    let log=[151;32];let context=CappedChainContext::new(log);
    let inner=oracle::hash(&[b"ats-capped-chain/profile/v1\0",&log,&1u64.to_be_bytes()]);
    let mut cases=[0usize;10];
    for pattern in 0..8 {
        let len=1025;
        let source:Vec<_>=(0..len).map(|i|event(i,match pattern {
            0=>i,1=>0,2=>i%7,3=>if i%32==0{i+1}else{0},4=>i/33,
            5=>i*19%257,6=>if i<65{i%2}else{i+3},_=>i%257,
        })).collect();
        let leaves=oracle::leaves(inner,&source);let mut distinct=BTreeSet::new();let mut counts=vec![0];
        let mut roots=BTreeMap::new();let mut expected_seeds=BTreeMap::new();
        let mut p=ScheduledCappedChainArchive::new(context,1).unwrap();let mut a=ScheduledCappedChainAudit::new(context,1).unwrap();
        let mut eager=CappedChainArchive::new(context,128).unwrap();let mut saved=Vec::new();let mut old_sources=Vec::new();let mut transcripts=Vec::new();
        let mut disclosed=0;let mut started=0;let mut audit_started=0;let mut plain=0;
        for (i,&value) in source.iter().enumerate() {
            let n=i+1;distinct.insert(value.key);counts.push(distinct.len());
            roots.insert((i,0),oracle::leaf_hash(context.binding(),leaves[i]));
            for height in 1..=n.trailing_zeros() {
                let interval=Interval{start:n-(1usize << height),height};let (left,right)=interval.children().unwrap();
                let children=[roots[&(left.start,left.height)],roots[&(right.start,right.height)]];
                let root=if n-interval.start<=distinct.len() {
                    let keys:BTreeSet<_>=source[interval.start..n].iter().map(|v|v.key).collect();
                    let (table,_)=oracle::table(interval,keys.into_iter().collect());expected_seeds.insert((interval.start,height),table.root().seed);
                    oracle::branch(context.binding(),interval,table.root(),children)
                } else {oracle::hash(&[b"ats-capped-chain/plain/v1\0",&context.binding(),&(interval.start as u64).to_be_bytes(),
                    &(height as u64).to_be_bytes(),&children[0],&children[1]])};
                roots.insert((interval.start,height),root);
            }
            let before=p.work();let before_a=a.work();let before_c=p.control_work();
            let e=eager.append(value,seed).unwrap();let t=p.append(value,seed).unwrap();assert_eq!(t.checkpoint,e.checkpoint);
            assert_eq!(a.append(value,&t).unwrap(),t.checkpoint);cases[0]+=1;
            let expected:Vec<_>=releases(n,false,true).into_iter().filter(|i|1usize << i.height<=counts[i.end().unwrap()]).collect();
            assert_eq!(t.disclosures.iter().map(|d|d.interval).collect::<Vec<_>>(),expected);
            for s in &t.disclosures {assert_eq!(s.seed,expected_seeds[&(s.interval.start,s.interval.height)]);}
            if expected.len()==2 {cases[1]+=1;} disclosed+=expected.len();
            for i in releases(n,false,false) {if 1usize << i.height<=counts[i.end().unwrap()] {started+=1;}else{plain+=1;}}
            audit_started+=releases(n,true,false).iter().filter(|i|1usize << i.height<=counts[i.end().unwrap()]).count();
            let w=p.work();let aw=a.work();let cw=p.control_work();let h=distinct.len().ilog2() as usize;
            let prep=w.chronology.intervals.prepare_steps-before.chronology.intervals.prepare_steps;
            let fini=w.chronology.intervals.finalize_steps-before.chronology.intervals.finalize_steps;
            assert!(prep<=p.schedule().prepare_step_limit(n));assert!(fini<=920*h);
            assert!(aw.chronology.intervals.prepare_steps+aw.chronology.intervals.finalize_steps
                -before_a.chronology.intervals.prepare_steps-before_a.chronology.intervals.finalize_steps<=196*h);
            assert_eq!(cw.classified-before_c.classified,n.trailing_zeros() as usize);
            assert_eq!(w.chronology.node_storage.items-before.chronology.node_storage.items,n.trailing_zeros() as usize);
            assert!(w.heads.capture.captures-before.heads.capture.captures<=1);
            assert!(w.heads.capture.saves-before.heads.capture.saves<=1);
            assert!(w.heads.capture.search_branches-before.heads.capture.search_branches<=256);
            assert!(w.heads.capture.insertion_branches-before.heads.capture.insertion_branches<=256);
            assert!(w.heads.capture.predecessor_branches-before.heads.capture.predecessor_branches<=256);
            assert!(w.heads.snapshots.build.hashes.hashes()-before.heads.snapshots.build.hashes.hashes()<=h+2);
            assert!(aw.heads.snapshots.hashes.hashes()-before_a.heads.snapshots.hashes.hashes()<=h+2);
            assert!(w.chronology.publication.fold_hashes-before.chronology.publication.fold_hashes<=3*(n.ilog2() as usize+1)+2);
            assert!(w.chronology.plain_nodes-before.chronology.plain_nodes<=2);
            assert!(aw.chronology.plain_nodes-before_a.chronology.plain_nodes<=2);
            if p.control.preparing!=0 {assert_eq!(prep,p.schedule().prepare_step_limit(n));cases[2]+=1;}
            let visits=cw.service.finalize_visits-before_c.service.finalize_visits;
            let done=cw.service.jobs_completed-before_c.service.jobs_completed;
            assert!(fini>=920*visits.saturating_sub(done));cases[3]+=visits.saturating_sub(done);
            assert_eq!(cw.service.jobs_started,started);assert_eq!(a.control_work().service.jobs_started,audit_started);
            assert_eq!(cw.plain_completed,plain);assert_eq!(cw.service.disclosed,disclosed);
            assert_eq!(w.chronology.transcript_capacity,disclosed);assert_eq!(aw.transcript_entries,disclosed);
            assert_eq!(w.heads,eager.work().heads);assert_eq!(w.chronology.publication,eager.work().chronology.publication);
            assert_eq!(w.chronology.leaf_hashes,eager.work().chronology.leaf_hashes);
            check_controller(&p.control,w.chronology,n,distinct.len());check_controller(&a.control,aw.chronology,n,distinct.len());
            for i in SetReadyRange::new(0,n,n).unwrap().filter(|i|i.height>0) {
                assert_eq!(p.core.nodes.get(i).unwrap().root,roots[&(i.start,i.height)]);cases[4]+=1;
            }
            assert_eq!(p.transcript(n).unwrap().0,t);transcripts.push(t);
            if [1,2,3,7,17,65,129,257,513,len].contains(&n) {
                for k in [source[0].key,value.key,key(1),key(7),key(len+1)] {saved.push((n,k,query(&p,&eager,n,k,&source)));cases[5]+=1;}
                for pos in [0,n/2,n-1] {
                    let proof=p.source(n,pos).unwrap();assert_eq!(proof,eager.source(n,pos).unwrap());
                    assert_eq!(verify_capped_source(context,p.checkpoint(n).unwrap(),pos,&proof.0),Some(leaves[pos]));
                    old_sources.push((n,pos,proof.0));cases[6]+=1;
                }
            }
        }
        for (n,k,proof) in saved {assert_eq!(query(&p,&eager,n,k,&source),proof);cases[7]+=1;}
        for (n,pos,proof) in old_sources {assert_eq!(p.source(n,pos).unwrap().0,proof);cases[7]+=1;}
        for old in [0,1,3,17,65,257,513,len] {for new in [old,(old+len)/2,len] {
            let proof=p.extension(old,new).unwrap();assert_eq!(proof,eager.extension(old,new).unwrap());
            assert!(verify_capped_extension(context,p.checkpoint(old).unwrap(),p.checkpoint(new).unwrap(),&proof.0));cases[8]+=1;
        }}
        let mut replay=ScheduledCappedChainAudit::new(context,1).unwrap();
        for (i,&v) in source.iter().enumerate() {let t=p.transcript(i+1).unwrap().0;assert_eq!(t,transcripts[i]);replay.append(v,&t).unwrap();cases[9]+=1;}
        assert_eq!(replay.current(),p.current());assert_eq!(replay.work(),a.work());
        assert_eq!(replay.control_work(),a.control_work());assert_eq!(replay.memory(),a.memory());
    }
    eprintln!("scheduled capped generic: streams=8 [appends,double_disclosures,unfinished_prepare_ticks,unfinished_finalize_visits,ready_roots,queries,sources,retained,extensions,late_replay]={cases:?}");
}

#[test]
fn scheduled_capped_exhaustive_source_births_freeze_closure_classifications_and_overlapping_slots() {
    let context=CappedChainContext::new([152;32]);let mut cases=[0usize;6];let mut overlapping=[false;3];
    for n in 0..=5 {
        for mut code in 0..3usize.pow(n as u32) {
            let source:Vec<_>=(0..n).map(|i|{let label=code%3;code/=3;event(i,label)}).collect();
            let mut p=ScheduledCappedChainArchive::new(context,1).unwrap();let mut a=ScheduledCappedChainAudit::new(context,1).unwrap();
            let mut eager=CappedChainArchive::new(context,128).unwrap();let mut seen=BTreeSet::new();let mut counts=vec![0];
            let mut saved=Vec::new();let mut saved_transcripts=Vec::new();
            for i in 0..n+9 {
                if i==n {
                    for t in 0..=n {
                        saved_transcripts.push((t,p.transcript(t).unwrap().0));
                        for k in 0..4 {saved.push((t,key(k),p.latest(t,&key(k)).unwrap().0));}
                    }
                }
                let v=if i<n {source[i]} else {event(i,20+i)};seen.insert(v.key);counts.push(seen.len());
                let expected=eager.append(v,seed).unwrap();let actual=p.append(v,seed).unwrap();
                assert_eq!(actual.checkpoint,expected.checkpoint);assert_eq!(a.append(v,&actual).unwrap(),actual.checkpoint);cases[1]+=1;
                check_controller(&p.control,p.work().chronology,i+1,seen.len());check_controller(&a.control,a.work().chronology,i+1,seen.len());
                for (role,c) in [&p.control,&a.control].into_iter().enumerate() {
                    for (height,l) in c.levels.iter().enumerate() {
                        for class in l.classes.slots.iter().flatten() {
                            let original=(1usize << height)<=counts[class.interval.end().unwrap()];
                            assert_eq!(class.indexed,original);cases[2]+=1;
                            if !original && (1usize << height)<=seen.len() {cases[3]+=1;}
                        }
                        if role==1 && (height==1 || height==2) && i+1>=2*(1usize << height) && (i+1)%(1usize << height)==0 {
                            // The new closure survives after the older one was
                            // consumed on this same tick; neither is overwritten.
                            assert_eq!(l.classes.len,1);assert_eq!(l.classes.first().unwrap().interval.end(),Some(i+1));
                            assert_eq!(c.work.peak_classification_len,2);overlapping[height]=true;cases[4]+=1;
                        }
                    }
                }
            }
            for (t,k,proof) in saved {
                assert_eq!(p.latest(t,&k).unwrap().0,proof);assert_eq!(p.latest(t,&k).unwrap(),eager.latest(t,&k).unwrap());
                assert!(verify_capped_latest(context,p.checkpoint(t).unwrap(),&k,&proof).is_some());cases[5]+=1;
            }
            for (t,transcript) in saved_transcripts {assert_eq!(p.transcript(t).unwrap().0,transcript);}
            cases[0]+=1;
        }
    }
    assert!(cases[3]>0 && overlapping[1] && overlapping[2]);
    eprintln!("scheduled capped exhaustive [ternary_streams,appends,pending_class_checks,current_D_would_reclassify,coincident_audit_closures,retained_queries]={cases:?}");
}

fn cyclic(interval:Interval,source:&[Event])->Hash {
    let mut keys:Vec<_>=source[interval.start..interval.end().unwrap()].iter().map(|e|e.key).collect();keys.sort();keys.dedup();
    for t in 0..4096 {
        let seed=oracle::seed(interval,t);let mut job=PackedSetJob::new(keys.clone(),seed,PackedSetMode::Root).unwrap();
        job.advance_graph(usize::MAX).unwrap();if job.is_cyclic(){return seed;}
    }
    panic!("finite cyclic fixture unavailable")
}
#[test]
fn scheduled_capped_failures_keep_original_proofs_disclosures_and_partial_service() {
    let context=CappedChainContext::new([153;32]);let source:Vec<_>=(0..9).map(|i|event(i,i%4)).collect();
    let target=Interval{start:4,height:1};let bad_seed=cyclic(target,&source);let mut cases=[0usize;4];
    for failure in 0..7 {
        let last=if failure>=5 {7}else{6};let mut p=ScheduledCappedChainArchive::new(context,1).unwrap();
        for &v in &source[..last] {p.append(v,seed).unwrap();}
        let histories:Vec<_>=(0..=last).flat_map(|t|(0..5).map(move|k|(t,k)))
            .map(|(t,k)|(t,k,p.history(t,&key(k)).unwrap())).collect();
        let sources:Vec<_>=(1..=last).flat_map(|t|(0..t).map(move|pos|(t,pos)))
            .map(|(t,pos)|(t,pos,p.source(t,pos).unwrap())).collect();
        let extensions:Vec<_>=(0..=last).flat_map(|t|(0..=t).map(move|m|(m,t)))
            .map(|(m,t)|(m,t,p.extension(m,t).unwrap())).collect();
        let transcripts:Vec<_>=(0..=last).map(|t|p.transcript(t).unwrap().0).collect();
        let before=p.work();let old=p.current().unwrap();
        let prepare=match failure {3=>0,4=>30,_=>usize::MAX};let finalize=match failure {5=>0,6=>3,_=>usize::MAX};
        let result=catch_unwind(AssertUnwindSafe(||p.append_budgeted(source[last],|i,t| {
            if i==target {match failure {0=>None,1=>Some(bad_seed),2=>panic!("capped scheduled sampler unwind"),_=>seed(i,t)}}else{seed(i,t)}
        },prepare,finalize)));
        match failure {
            0=>assert_eq!(result.unwrap(),Err(CappedArchiveError::Kernel(SetChainArchiveError::Interval(SetIntervalError::UnavailableSeed)))),
            1=>assert_eq!(result.unwrap(),Err(CappedArchiveError::Kernel(SetChainArchiveError::Interval(SetIntervalError::TrialLimit)))),
            2=>assert!(result.is_err()),
            3|4=>assert_eq!(result.unwrap(),Err(CappedArchiveError::PreparationDeadline(target))),
            _=>assert_eq!(result.unwrap(),Err(CappedArchiveError::FinalizationDeadline(target))),
        }
        let after=p.work();assert_eq!(p.current(),Err(CappedArchiveError::Failed));assert_eq!(p.checkpoint(last).unwrap(),old);
        assert!(p.checkpoint(last+1).is_err());assert_eq!(p.append(source[last],seed),Err(CappedArchiveError::Failed));
        assert_eq!(after.chronology.events,before.chronology.events);assert_eq!(after.heads.chain.chain_hashes,before.heads.chain.chain_hashes+1);
        assert_eq!(after.chronology.publication,before.chronology.publication);
        let w=after.chronology.intervals;let prior=before.chronology.intervals;
        if failure==0 || failure==2 {assert_eq!(w.seed_requests-prior.seed_requests,1);}
        if failure==1 {assert_eq!(w.trials-prior.trials,p.schedule().window(target).unwrap().trial_limit);}
        if failure==3 || failure==4 {assert_eq!(w.prepare_steps-prior.prepare_steps,prepare);}
        if failure>=5 {assert_eq!(w.finalize_steps-prior.finalize_steps,finalize);}
        if failure==4 {assert!(w.hashes>prior.hashes);}
        for (t,k,proof) in histories {
            let again=p.history(t,&key(k)).unwrap();assert_eq!(again.0,proof.0);assert_eq!(again.1,proof.1);
            assert!(again.2.lookup.posting_search_width<=t-proof.0.endpoint.snapshot.cut);cases[0]+=1;
        }
        for (t,pos,proof) in sources {assert_eq!(p.source(t,pos).unwrap(),proof);cases[1]+=1;}
        for (m,t,proof) in extensions {assert_eq!(p.extension(m,t).unwrap(),proof);cases[2]+=1;}
        for (t,transcript) in transcripts.into_iter().enumerate() {assert_eq!(p.transcript(t).unwrap().0,transcript);cases[3]+=1;}
        if failure>=5 {assert!(p.transcript(7).unwrap().1.chronology.disclosure_reads>0);}
    }
    eprintln!("scheduled capped producer failures=7 [retained_history,source,extension,disclosures]={cases:?}");
}

#[test]
fn scheduled_capped_audit_rejects_bad_disclosures_source_and_missed_deadlines() {
    let context=CappedChainContext::new([154;32]);let source:Vec<_>=(0..10).map(|i|event(i,i%4)).collect();
    let mut p=ScheduledCappedChainArchive::new(context,1).unwrap();
    let transcripts:Vec<_>=source.iter().map(|&v|p.append(v,seed).unwrap()).collect();let mut cases=0;
    for mutation in 0..9 {
        let mut a=ScheduledCappedChainAudit::new(context,1).unwrap();for i in 0..6 {a.append(source[i],&transcripts[i]).unwrap();}
        let mut transcript=transcripts[6].clone();assert_eq!(transcript.disclosures.len(),2);let mut value=source[6];
        match mutation {
            0=>{transcript.disclosures.pop();},1=>transcript.disclosures.push(transcript.disclosures[0]),
            2=>transcript.disclosures.swap(0,1),3=>transcript.disclosures[0].interval.start+=2,
            4=>transcript.checkpoint.count+=1,5=>transcript.checkpoint.root[0]^=1,6=>value.record[0]^=1,
            7=>transcript.disclosures[0].seed=cyclic(transcript.disclosures[0].interval,&source),
            _=>{
                let i=transcript.disclosures[0].interval;let mut changed=false;
                let keys:Vec<_>=source[i.start..i.end().unwrap()].iter().map(|e|e.key).collect::<BTreeSet<_>>().into_iter().collect();
                for t in 128..1024 {
                    let seed=oracle::seed(i,t);let mut j=PackedSetJob::new(keys.clone(),seed,PackedSetMode::Root).unwrap();j.advance_graph(usize::MAX).unwrap();
                    if !j.is_cyclic() {transcript.disclosures[0].seed=seed;changed=true;break;}
                }
                assert!(changed);
            }
        }
        let accepted=a.append(value,&transcript);
        if mutation<7 {assert!(accepted.is_err());}else{
            assert_eq!(accepted.unwrap(),transcripts[6].checkpoint);assert!(a.append(source[7],&transcripts[7]).is_err());
        }
        assert_eq!(a.current(),Err(CappedArchiveError::Failed));assert_eq!(a.append(source[8],&transcripts[8]),Err(CappedArchiveError::Failed));cases+=1;
    }
    for budget in [0,30] {
        let mut a=ScheduledCappedChainAudit::new(context,1).unwrap();for i in 0..7 {a.append(source[i],&transcripts[i]).unwrap();}
        let before=a.work();assert_eq!(a.append_budgeted(source[7],&transcripts[7],budget),
            Err(CappedArchiveError::FinalizationDeadline(Interval{start:4,height:1})));
        let after=a.work();assert_eq!(after.chronology.events,before.chronology.events);
        assert_eq!(after.chronology.intervals.prepare_steps+after.chronology.intervals.finalize_steps
            -before.chronology.intervals.prepare_steps-before.chronology.intervals.finalize_steps,budget);
        assert_eq!(a.current(),Err(CappedArchiveError::Failed));cases+=1;
    }
    let mut hot=ScheduledCappedChainArchive::new(context,1).unwrap();let mut a=ScheduledCappedChainAudit::new(context,1).unwrap();
    for i in 0..2 {a.append(event(i,0),&hot.append(event(i,0),seed).unwrap()).unwrap();}
    let mut t=hot.append(event(2,0),seed).unwrap();assert!(t.disclosures.is_empty());t.disclosures.push(transcripts[2].disclosures[0]);
    assert_eq!(a.append(event(2,0),&t),Err(CappedArchiveError::InvalidTranscript));cases+=1;
    assert!(matches!(ScheduledCappedChainArchive::new(context,0),Err(CappedArchiveError::InvalidSchedule)));
    assert!(matches!(ScheduledCappedChainAudit::new(context,0),Err(CappedArchiveError::InvalidSchedule)));
    eprintln!("scheduled capped audit faults={cases} invalid_schedule_parameters=2 delayed_seed_use_cases=2");
}

#[test]
fn scheduled_capped_hot_state_has_no_set_jobs_and_old_queries_keep_the_original_window() {
    let context=CappedChainContext::new([155;32]);let mut p=ScheduledCappedChainArchive::new(context,128).unwrap();
    let mut a=ScheduledCappedChainAudit::new(context,128).unwrap();let mut saved=Vec::new();let mut checks=0;
    let mut max_heap=0;let mut max_rows=0;let mut max_classifications=0;
    for n in 1..=65539usize {
        let t=p.append(event(n-1,0),|_,_|panic!("hot Plain chronology requested a set seed")).unwrap();assert!(t.disclosures.is_empty());
        assert_eq!(a.append(event(n-1,0),&t).unwrap(),t.checkpoint);
        if [1,2,3,37,257,4099,16385].contains(&n) {
            for k in [0,1] {saved.push((n,k,t.checkpoint,p.latest(n,&key(k)).unwrap().0,p.transcript(n).unwrap().0));}
        }
        if n<=16 || n.is_power_of_two() || [37,257,4099,16385,65539].contains(&n) {
            let w=p.work();let aw=a.work();check_controller(&p.control,w.chronology,n,1);check_controller(&a.control,aw.chronology,n,1);
            assert_eq!(w.chronology.intervals,SetChainIntervalWork::default());assert_eq!(aw.chronology.intervals,SetChainIntervalWork::default());
            assert_eq!(p.control_work().service.prepare_visits,0);assert_eq!(p.control_work().service.finalize_visits,0);
            assert_eq!(a.control_work().service.prepare_visits,0);assert_eq!(a.control_work().service.finalize_visits,0);
            assert_eq!(w.chronology.transcript_allocations,0);assert_eq!(aw.transcript_entries,0);
            let m=p.memory();let am=a.memory();assert_eq!(m.archive.full_nodes,0);assert_eq!(m.archive.table_heap_bytes,0);
            assert_eq!(m.archive.helper_heap_bytes,0);assert_eq!(m.archive.live_runs,0);assert_eq!(am.audit.live_runs,0);
            assert_eq!(am.audit.publication.records,0);assert_eq!(am.audit.publication.tails,0);
            assert!(am.audit.cached_roots<=4*am.audit.root_heights);assert_eq!(am.audit.heads.capture.keys,1);
            if n>=2 {assert_eq!(am.audit.heads.heap_bytes(),328);}
            max_heap=max_heap.max(am.heap_bytes());max_rows=max_rows.max(am.control.queued_rows);
            max_classifications=max_classifications.max(am.control.pending_classifications);checks+=1;
        }
    }
    for (n,k,cp,proof,t) in saved {
        let (again,w)=p.latest(n,&key(k)).unwrap();assert_eq!(again,proof);assert_eq!(p.transcript(n).unwrap().0,t);
        assert_eq!(p.checkpoint(n).unwrap(),cp);assert_eq!(verify_capped_latest(context,cp,&key(k),&proof).unwrap().is_some(),k==0);
        if k==0 {assert_eq!(w.lookup.posting_search_width,1);assert_eq!(w.lookup.posting_comparisons,1);}
    }
    eprintln!("scheduled capped hot: appends=65539 retained_queries_and_transcripts=14 clipped_one_comparison_searches=7 structural_checks={checks} max_sampled_audit_requested_heap={max_heap} max_queued_rows={max_rows} max_pending_classes={max_classifications}");
}

fn hash_terms(terms:&[(usize,usize)]) -> (usize,u128,u128) {
    (terms.iter().map(|&(n,_)|n).sum(),terms.iter().map(|&(n,b)|n as u128*b as u128).sum(),
        terms.iter().map(|&(n,b)|n as u128*(b as u128+9).div_ceil(64)).sum())
}
fn completed_hashes(distinct:usize,trials:usize,table:bool)->(usize,u128,u128) {
    let vertices=2*(2*distinct).next_power_of_two();let blocks=vertices.div_ceil(128);
    hash_terms(&[((trials+usize::from(table))*distinct,b"ats-packed-set/key/v1\0".len()+64),
        (blocks,b"ats-packed-set/block/v1\0".len()+48),(blocks-1,b"ats-packed-set/node/v1\0".len()+64),
        (1,b"ats-packed-set/root/v1\0".len()+104),(1,b"ats-set-chain/branch/v1\0".len()+144)])
}
#[test]
fn scheduled_capped_hash_ledger_counts_completed_and_partial_jobs_for_both_replay_roles() {
    let context=CappedChainContext::new([156;32]);let source:Vec<_>=(0..1025).map(|i|event(i,i%113)).collect();
    let mut p=ScheduledCappedChainArchive::new(context,1).unwrap();let mut a=ScheduledCappedChainAudit::new(context,1).unwrap();
    let mut completed=[(0usize,0u128,0u128);2];let mut known=0;let mut counts=vec![0];let mut distinct=BTreeSet::new();
    for (i,&v) in source.iter().enumerate() {
        let n=i+1;distinct.insert(v.key);counts.push(distinct.len());
        let mut audit_candidates:BTreeSet<_>=a.control.levels.iter().filter_map(|l|l.job.as_ref())
            .map(|j|(j.interval().start,j.interval().height)).collect();
        for interval in releases(n,true,false) {
            if 1usize << interval.height<=counts[interval.end().unwrap()] {audit_candidates.insert((interval.start,interval.height));}
        }
        let t=p.append(v,seed).unwrap();a.append(v,&t).unwrap();
        while known<p.core.tables.len() {
            let table=p.core.tables.get(known).unwrap();let i=table.interval();let set=table.set().root();
            let trials=(0..256).position(|trial|oracle::seed(i,trial)==set.seed).unwrap()+1;
            let (h,b,c)=completed_hashes(set.distinct,trials,true);completed[0].0+=h;completed[0].1+=b;completed[0].2+=c;known+=1;
        }
        let live:BTreeSet<_>=a.control.levels.iter().filter_map(|l|l.job.as_ref())
            .map(|j|(j.interval().start,j.interval().height)).collect();
        for &(start,height) in audit_candidates.difference(&live) {
            let d=source[start..start+(1usize << height)].iter().map(|v|v.key).collect::<BTreeSet<_>>().len();
            let (h,b,c)=completed_hashes(d,1,false);completed[1].0+=h;completed[1].1+=b;completed[1].2+=c;
        }
        for (role,(control,w)) in [(&p.control,p.work().chronology),(&a.control,a.work().chronology)].into_iter().enumerate() {
            let (mut h,mut b,mut c)=completed[role];
            for j in control.levels.iter().filter_map(|l|l.job.as_ref()) {
                h+=j.work().hashes();b+=j.work().hashed_bytes();c+=j.work().sha256_compressions();
            }
            assert_eq!((w.intervals.hashes,w.intervals.hashed_bytes,w.intervals.sha256_compressions),(h,b,c));
            let outside=hash_terms(&[(w.leaf_hashes,b"ats-set-chain/leaf/v1\0".len()+144),
                (w.plain_nodes,b"ats-capped-chain/plain/v1\0".len()+112),(n+1,b"ats-capped-chain/endpoint/v1\0".len()+144)]);
            assert_eq!(w.endpoint_hashes,n+1);
            assert_eq!(w.hashes(),h+outside.0+w.publication.hashes());
            assert_eq!(w.hashed_bytes(),b+outside.1+w.publication.hashed_bytes());
            assert_eq!(w.sha256_compressions(),c+outside.2+w.publication.sha256_compressions());
        }
    }
    eprintln!("scheduled capped ledgers: prefixes=1025 role_checks=2050 completed_table_headers={known}");
}

#[test]
fn scheduled_capped_availability_parameters_and_late_trial_cap_never_restart_at_snapshot_cuts() {
    let context=CappedChainContext::new([157;32]);let mut reference=None;let mut checks=0;
    for bits in [1u16,128,u16::MAX] {
        let mut p=ScheduledCappedChainArchive::new(context,bits).unwrap();let mut a=ScheduledCappedChainAudit::new(context,bits).unwrap();
        let mut transcript=Vec::new();
        for i in 0..513 {let v=event(i,i%113);let t=p.append(v,seed).unwrap();a.append(v,&t).unwrap();transcript.push(t);checks+=1;}
        if let Some(ref expected)=reference {assert_eq!(&transcript,expected);}else{reference=Some(transcript);}
        assert_eq!(p.current(),a.current());
    }
    let source:Vec<_>=(0..515).map(|i|event(i,i%113)).collect();let target=Interval{start:512,height:1};
    let bad=cyclic(target,&source);let mut p=ScheduledCappedChainArchive::new(context,1).unwrap();
    for &v in &source[..514] {p.append(v,seed).unwrap();}
    let proof=p.latest(514,&key(0)).unwrap().0;let before=p.work();
    let result=p.append(source[514],|i,t|if i==target {Some(bad)}else{seed(i,t)});
    assert_eq!(result,Err(CappedArchiveError::Kernel(SetChainArchiveError::Interval(SetIntervalError::TrialLimit))));
    let global=1+2*(usize::BITS-target.end().unwrap().leading_zeros()) as usize+2;
    let local=1+2*(usize::BITS-(target.end().unwrap()-proof.endpoint.snapshot.cut).leading_zeros()) as usize+2;
    assert_eq!(global,23);assert!(global>local);
    assert_eq!(p.work().chronology.intervals.trials-before.chronology.intervals.trials,global);
    assert_eq!(p.work().chronology.intervals.seed_requests-before.chronology.intervals.seed_requests,global);
    assert_eq!(p.latest(514,&key(0)).unwrap().0,proof);assert_eq!(p.current(),Err(CappedArchiveError::Failed));
    eprintln!("scheduled capped parameters: matched_original_checkpoints={checks} late_cap={global} invalid_snapshot_restarted_cap={local} snapshot_cut={}",proof.endpoint.snapshot.cut);
}
