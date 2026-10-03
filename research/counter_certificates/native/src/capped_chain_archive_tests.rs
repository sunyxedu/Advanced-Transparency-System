use crate::*;
use super::oracle::{self, Fixture, event, key};
use crate::set_chain_oracle as old;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Default)]
struct Costs {
    full: usize, plain: usize, rows: usize, trials: usize, prepare_bound: usize,
    table_hashes: usize, root_hashes: usize, plain_runs: usize, plain_rows: usize,
    publication_roots: usize, publication_leaves: usize, prior_cover: Vec<Interval>,
}
impl Costs {
    fn append(&mut self, f: &Fixture, count: usize) {
        for height in 1..=count.trailing_zeros() {
            let interval = Interval { start: count - (1usize << height), height };
            let node = f.tree.find(interval);
            if let Some(table) = &node.set {
                self.full += 1; let root = table.root(); let d = root.distinct; self.rows += d;
                let trials = (0..128).position(|t| old::seed(interval, t) == root.seed).unwrap() + 1;
                let blocks = table.memory().padded_block_bits / 256;
                self.trials += trials; self.prepare_bound += (32 * trials + 7) * d;
                self.table_hashes += trials * d + d + 2 * blocks + 1;
                self.root_hashes += d + 2 * blocks + 1;
            } else {
                self.plain += 1;
                for child in node.children.as_ref().unwrap().iter() {
                    if child.leaf.is_some() { self.plain_runs += 1; self.plain_rows += 1; }
                    else if let Some(set) = &child.set { self.plain_runs += 1; self.plain_rows += set.root().distinct; }
                }
            }
        }
        let cover = oracle::cover(0, count, count);
        let same = self.prior_cover.iter().zip(&cover).take_while(|(a,b)| a == b).count();
        self.publication_roots += cover.len() - same;
        self.publication_leaves += cover[same..].iter().filter(|i| i.height == 0).count(); self.prior_cover = cover;
    }
    fn check(&self, p: &CappedChainArchive, a: &CappedChainAudit, count: usize, distinct: usize) {
        let pw = p.work(); let aw = a.work(); let w = pw.chronology; let z = aw.chronology;
        let nodes = count - count.count_ones() as usize;
        for v in [w, z] {
            assert_eq!(v.events, count); assert_eq!(v.full_nodes, self.full); assert_eq!(v.plain_nodes, self.plain);
            assert_eq!(v.full_nodes + v.plain_nodes, nodes);
            assert_eq!(v.plain_consumed_runs, self.plain_runs); assert_eq!(v.plain_consumed_rows, self.plain_rows);
            assert_eq!(v.endpoint_hashes, count + 1); assert_eq!(v.leaf_run_allocations, count);
            assert_eq!(v.intervals.jobs, self.full); assert_eq!(v.intervals.completed, self.full);
            assert_eq!(v.intervals.distinct_rows, self.rows);
            assert_eq!(v.publication_root_reads, self.publication_roots);
            assert_eq!(v.publication.fold_hashes, self.publication_roots);
            assert_eq!(v.publication.hashes(), self.publication_roots + count + 2);
            let terms = [(v.leaf_hashes, b"ats-set-chain/leaf/v1\0".len() + 144),
                (self.plain, b"ats-capped-chain/plain/v1\0".len() + 112),
                (count + 1, b"ats-capped-chain/endpoint/v1\0".len() + 144)];
            assert_eq!(v.hashed_bytes(), terms.iter().map(|&(n,b)| n as u128 * b as u128).sum::<u128>()
                + v.intervals.hashed_bytes + v.publication.hashed_bytes());
            assert_eq!(v.sha256_compressions(), terms.iter().map(|&(n,b)| n as u128 * (b as u128 + 9).div_ceil(64)).sum::<u128>()
                + v.intervals.sha256_compressions + v.publication.sha256_compressions());
        }
        assert_eq!(pw.heads.chain, aw.heads.chain);
        assert_eq!(pw.heads.snapshots.build.hashes, aw.heads.snapshots.hashes);
        assert_eq!(pw.heads.capture, aw.heads.capture);
        assert_eq!(w.intervals.trials, self.trials); assert_eq!(w.intervals.seed_requests, self.trials);
        assert_eq!(z.intervals.trials, self.full); assert_eq!(z.intervals.seed_requests, self.full);
        assert!(w.intervals.prepare_steps <= self.prepare_bound); assert!(w.intervals.finalize_steps <= 230 * self.rows);
        assert!(z.intervals.prepare_steps <= 39 * self.rows); assert!(z.intervals.finalize_steps <= 10 * self.rows);
        assert_eq!(w.intervals.hashes, self.table_hashes); assert_eq!(z.intervals.hashes, self.root_hashes);
        assert_eq!(w.leaf_hashes, count + self.publication_leaves); assert_eq!(z.leaf_hashes, count);
        assert_eq!(w.publication_source_reads, self.publication_leaves); assert_eq!(z.publication_source_reads, 0);
        assert_eq!(w.node_storage.items, nodes); assert_eq!(w.table_storage.items, self.full);
        assert_eq!(z.node_storage.items, 0); assert_eq!(z.table_storage.items, 0);
        assert_eq!(w.transcript_capacity, self.full); assert_eq!(aw.transcript_entries, self.full);
        assert_eq!(aw.root_writes, count + nodes);
        assert_eq!(pw.hashes(), pw.heads.hashes() + count + self.publication_leaves + self.plain + count + 1
            + self.table_hashes + self.publication_roots + count + 2);
        assert_eq!(aw.hashes(), aw.heads.hashes() + count + self.plain + count + 1
            + self.root_hashes + self.publication_roots + count + 2);
        let m = p.memory(); let am = a.memory();
        assert_eq!(m.nodes, nodes); assert_eq!(m.full_nodes, self.full); assert_eq!(m.plain_nodes, self.plain);
        assert_eq!(m.heads.source_events, count); assert_eq!(m.heads.distinct, distinct);
        assert_eq!(m.frontier_entries, count.count_ones() as usize); assert_eq!(am.frontier_entries, m.frontier_entries);
        assert_eq!(m.live_rows, am.live_rows); assert_eq!(m.live_runs, am.live_runs);
        assert_eq!(m.live_row_capacity, am.live_row_capacity);
        assert!(m.live_rows < 2 * distinct || count == 0); assert!(m.live_row_capacity <= 2 * m.live_rows);
        assert!(m.node_slot_bytes <= 32 + 2 * std::mem::size_of::<usize>());
        assert!(m.node_slot_bytes < std::mem::size_of::<SetIntervalTable>());
        assert_eq!(am.publication.records, 0); assert_eq!(am.publication.tails, 0);
        assert_eq!(m.publication.tails, count); assert!(m.publication.records < 6 * count || count == 0);
        assert_eq!(am.heads.capture.keys, distinct); assert!(am.cached_roots <= 4 * am.root_heights);
        assert_eq!(am.root_heights, if count == 0 { 0 } else { count.ilog2() as usize + 1 });
    }
}
#[derive(Default, Debug)]
struct Cases { appends: usize, frames: usize, queries: usize, sources: usize, extensions: usize,
    suffix_checks: usize, retained: usize, plain_steps: usize, full_steps: usize }
fn append(p: &mut CappedChainArchive, a: &mut CappedChainAudit, f: &Fixture, costs: &mut Costs, t: usize, c: &mut Cases) {
    let v = f.leaves[t - 1].event;
    let transcript = p.append(v, |i,t| Some(old::seed(i,t))).unwrap();
    assert_eq!(transcript.checkpoint, f.cp(t)); assert_eq!(a.append(v, &transcript).unwrap(), f.cp(t));
    assert_eq!(p.transcript(t).unwrap().0, transcript); assert_eq!(p.current().unwrap(), f.cp(t));
    costs.append(f, t); costs.check(p, a, t, f.distinct[t]); c.appends += 1;
}
fn query(p: &CappedChainArchive, f: &Fixture, t: usize, label: usize, c: &mut Cases) -> CappedQueryProof {
    let key = key(label); let cp = f.cp(t); let values = f.values(t, &key);
    let expected = values.last().map(|v| f.leaves[v.position]);
    let (proof, work) = p.latest(t, &key).unwrap(); assert_eq!(proof, f.query(t, &key));
    assert_eq!(verify_capped_latest(f.context, cp, &key, &proof), Some(expected));
    let (history, actual, hw) = p.history(t, &key).unwrap(); assert_eq!(actual, values); assert_eq!(proof, history);
    assert!(verify_capped_history(f.context, cp, &key, &history, &actual));
    assert_eq!(hw.lookup.output_records, values.len()); assert_eq!(hw.hashes(), work.hashes());
    let cut = proof.endpoint.snapshot.cut; let gap = expected.map_or(t, |v| t - v.position - 1);
    let h = (gap + 2).min(f.distinct[t] + 2).next_power_of_two().ilog2() as usize;
    assert!(work.chronology.source_reads + work.chronology.node_reads + work.table_reads <= 128 * h * h);
    assert!(work.hashes() <= 128 * h * h); assert!(work.chronology.prefix_record_reads <= 12 * h + 1);
    assert!(work.lookup.directory.branches <= 256);
    assert!(work.lookup.posting_search_width <= t - cut);
    assert!(work.lookup.posting_comparisons <= (t - cut + 1).ilog2() as usize + 1);
    assert_eq!(work.endpoint_source_reads, if t == 0 { 0 } else { 2 }); assert_eq!(work.endpoint_spans, 1);
    let threshold = expected.map_or(0, |v| v.position + 1);
    assert_eq!(p.suffix_absence(t, &key, threshold).unwrap().0, proof);
    assert!(verify_capped_suffix_absence(f.context, cp, &key, threshold, &proof)); c.suffix_checks += 1;
    if let Some(head) = expected {
        assert_eq!(p.suffix_absence(t, &key, head.position), Err(CappedArchiveError::Present));
        assert!(!verify_capped_suffix_absence(f.context, cp, &key, head.position, &proof)); c.suffix_checks += 1;
    }
    c.queries += 1; c.plain_steps += work.plain_steps; c.full_steps += work.full_steps; proof
}
fn source(p: &CappedChainArchive, f: &Fixture, t: usize, position: usize, c: &mut Cases) -> CappedSourceQuery {
    let (proof, w) = p.source(t, position).unwrap(); assert_eq!(proof, f.source(t, position));
    assert_eq!(verify_capped_source(f.context, f.cp(t), position, &proof), Some(f.leaves[position]));
    let h = (t - position + 1).next_power_of_two().ilog2() as usize;
    assert!(w.chronology.source_reads + w.chronology.node_reads + w.table_reads <= 16 * h);
    c.sources += 1; proof
}
fn extension(p: &CappedChainArchive, f: &Fixture, from: usize, to: usize, c: &mut Cases) -> CappedExtensionProof {
    let (proof, work) = p.extension(from, to).unwrap(); assert_eq!(proof, f.extension(from, to));
    assert!(verify_capped_extension(f.context, f.cp(from), f.cp(to), &proof));
    assert_eq!(work.plain_steps + work.full_steps, proof.chronology.merge_branches.len());
    c.extensions += 1; proof
}

#[test]
fn capped_archive_exhaustive_original_proofs_and_independent_current_replay() {
    let mut cases = Cases::default(); let mut streams = 0;
    for n in 0..=7 {
        for bits in 0..1usize << n {
            let input: Vec<_> = (0..n).map(|i| event(i, (bits >> i) & 1)).collect();
            let mut f = Fixture::new(input); f.publish_to(n + 3);
            let mut p = CappedChainArchive::new(f.context, 128).unwrap(); let mut a = CappedChainAudit::new(f.context).unwrap();
            let mut costs = Costs::default(); costs.check(&p, &a, 0, 0);
            assert_eq!(p.current().unwrap(), f.cp(0)); assert_eq!(a.current().unwrap(), f.cp(0));
            for t in 1..=n { append(&mut p, &mut a, &f, &mut costs, t, &mut cases); }
            let mut saved = Vec::new(); let mut sources = Vec::new(); let mut extensions = Vec::new();
            for t in 0..=n {
                let (cp, w) = p.checkpoint_with_work(t).unwrap(); assert_eq!(cp, f.cp(t)); assert_eq!(w.hashes(), 1); cases.frames += 1;
                for label in 0..4 { saved.push((t, label, query(&p, &f, t, label, &mut cases))); }
                for position in 0..t { sources.push((t, position, source(&p, &f, t, position, &mut cases))); }
                for from in 0..=t { extensions.push((from, t, extension(&p, &f, from, t, &mut cases))); }
            }
            for t in n + 1..=n + 3 { append(&mut p, &mut a, &f, &mut costs, t, &mut cases); }
            for (t, label, proof) in saved { assert_eq!(query(&p, &f, t, label, &mut cases), proof); cases.retained += 1; }
            for (t, pos, proof) in sources { assert_eq!(source(&p, &f, t, pos, &mut cases), proof); cases.retained += 1; }
            for (from, to, proof) in extensions { assert_eq!(extension(&p, &f, from, to, &mut cases), proof); cases.retained += 1; }
            streams += 1;
        }
    }
    eprintln!("capped eager exhaustive streams={streams} {cases:?}");
}

#[test]
fn capped_archive_mixed_scale_retains_exact_proofs_across_future_growth_and_plain_anchors() {
    let mut cases = Cases::default();
    for pattern in 0..8 {
        let n = 513; let input: Vec<_> = (0..n).map(|i| event(i, match pattern {
            0 => 0, 1 => i, 2 => i % 3, 3 => i % 17, 4 => if i % 13 == 0 { i } else { 0 },
            5 => if i < 300 { 0 } else { i }, 6 => if i < 37 { i } else { 3 }, _ => i / 5,
        })).collect();
        let mut f = Fixture::new(input); f.publish_to(n + 127);
        let mut p = CappedChainArchive::new(f.context, 128).unwrap(); let mut a = CappedChainAudit::new(f.context).unwrap();
        let mut costs = Costs::default();
        for t in 1..=n { append(&mut p, &mut a, &f, &mut costs, t, &mut cases); }
        let mut saved = Vec::new(); let mut sources = Vec::new(); let mut extensions = Vec::new(); let mut transcripts = Vec::new();
        for t in [0, 1, 2, 3, 7, 15, 37, 63, 127, 255, 257, 511, 513] {
            assert_eq!(p.checkpoint(t).unwrap(), f.cp(t)); cases.frames += 1;
            transcripts.push((t, p.transcript(t).unwrap()));
            for label in [0,1,2,3,7,17,98,500,10000] { saved.push((t,label,query(&p,&f,t,label,&mut cases))); }
            for position in [0, t / 2, t.saturating_sub(1)] {
                if position < t { sources.push((t,position,source(&p,&f,t,position,&mut cases))); }
            }
            for from in [0, t / 2, t] { extensions.push((from,t,extension(&p,&f,from,t,&mut cases))); }
        }
        for t in n + 1..=n + 127 { append(&mut p, &mut a, &f, &mut costs, t, &mut cases); }
        for (t,l,proof) in saved { assert_eq!(query(&p,&f,t,l,&mut cases),proof); cases.retained += 1; }
        for (t,pos,proof) in sources { assert_eq!(source(&p,&f,t,pos,&mut cases),proof); cases.retained += 1; }
        for (from,to,proof) in extensions { assert_eq!(extension(&p,&f,from,to,&mut cases),proof); cases.retained += 1; }
        for (t,transcript) in transcripts { assert_eq!(p.transcript(t).unwrap(),transcript); }
    }
    let labels = [0,1,2,0,0,0,0,1,0,0,0,0];
    let mut f = Fixture::new(labels.iter().enumerate().map(|(i,&k)| event(i,k)).collect()); f.publish_to(12);
    let mut p = CappedChainArchive::new(f.context,128).unwrap();
    for i in 0..12 { p.append(f.leaves[i].event, |i,t| Some(old::seed(i,t))).unwrap(); }
    for label in [1,10000] {
        let (proof,w) = p.latest(12,&key(label)).unwrap(); assert_eq!(proof,f.query(12,&key(label)));
        assert!(w.plain_steps > 0); assert_eq!(proof.endpoint.snapshot.cut,7);
        if label == 1 { assert!(matches!(proof.claim,CappedClaim::Recent(_))); }
        else { assert!(matches!(proof.claim,CappedClaim::Snapshot{..})); }
    }
    assert!(cases.plain_steps > 0 && cases.full_steps > 0);
    eprintln!("capped eager scale streams=8 plain_anchor_cases=2 {cases:?}");
}

#[test]
fn capped_archive_hot_stream_uses_no_set_tables_and_old_queries_ignore_future_volume() {
    let context = CappedChainContext::new([143;32]);
    let mut p = CappedChainArchive::new(context,128).unwrap(); let mut a = CappedChainAudit::new(context).unwrap();
    let points = [1,2,3,37,257,4099,16385]; let mut saved = Vec::new();
    let mut max_live_rows = 0; let mut max_audit_heap = 0;
    for t in 1..=65539usize {
        let transcript = p.append(event(t-1,0),|_,_| panic!("Plain hot stream requested a set seed")).unwrap();
        assert!(transcript.seeds.is_empty()); assert_eq!(a.append(event(t-1,0),&transcript).unwrap(),transcript.checkpoint);
        if points.contains(&t) {
            for label in [0,1] {
                let proof = p.latest(t,&key(label)).unwrap().0;
                let source = p.source(t,t-1).unwrap().0;
                saved.push((t,label,transcript.checkpoint,proof,source,p.transcript(t).unwrap()));
            }
        }
        if t <= 16 || points.contains(&t) || t.is_power_of_two() || t == 65539 {
            let m = p.memory(); let am = a.memory();
            assert_eq!(m.full_nodes,0); assert_eq!(m.table_heap_bytes,0); assert_eq!(m.helper_heap_bytes,0);
            assert_eq!(m.nodes,t-t.count_ones() as usize); assert!(m.live_rows <= 1);
            assert_eq!(m.live_rows,am.live_rows); assert_eq!(am.heads.capture.keys,1);
            assert_eq!(am.publication.records,0); assert_eq!(am.publication.tails,0);
            assert!(am.cached_roots <= 4 * (t.ilog2() as usize+1));
            if t >= 2 { assert_eq!(am.heads.heap_bytes(),328); }
            max_live_rows = max_live_rows.max(m.live_rows); max_audit_heap = max_audit_heap.max(am.heap_bytes());
        }
    }
    for (t,label,cp,proof,source,transcript) in saved {
        let (again,w) = p.latest(t,&key(label)).unwrap(); assert_eq!(again,proof);
        assert_eq!(p.source(t,t-1).unwrap().0,source); assert_eq!(p.transcript(t).unwrap(),transcript);
        assert_eq!(p.checkpoint(t).unwrap(),cp); assert!(verify_capped_source(context,cp,t-1,&source).is_some());
        assert_eq!(verify_capped_latest(context,cp,&key(label),&proof).unwrap().is_some(),label==0);
        if label==0 { assert_eq!(w.lookup.posting_search_width,1); assert_eq!(w.lookup.posting_comparisons,1); }
        let (history,values,_) = p.history(t,&key(label)).unwrap(); assert_eq!(history,proof);
        assert_eq!(values.len(),if label==0 {t} else {0}); assert!(verify_capped_history(context,cp,&key(label),&proof,&values));
    }
    let w=p.work(); let z=a.work();
    assert_eq!(w.chronology.intervals,SetChainIntervalWork::default());
    assert_eq!(z.chronology.intervals,SetChainIntervalWork::default());
    assert_eq!(w.chronology.transcript_allocations,0); assert_eq!(z.transcript_entries,0);
    assert_eq!(w.chronology.plain_nodes,65539-65539usize.count_ones() as usize);
    eprintln!("capped eager hot: appends=65539 retained_queries=14 retained_source_and_transcript=14 histories=14 clipped_searches=7 max_live_rows={max_live_rows} max_requested_audit_heap={max_audit_heap}");
}

fn replay_before(context:CappedChainContext, source:&[Event], transcript:&[CappedArchiveAppend], count:usize) -> CappedChainAudit {
    let mut a=CappedChainAudit::new(context).unwrap();
    for i in 0..count { a.append(source[i],&transcript[i]).unwrap(); } a
}
#[test]
fn capped_archive_rejects_false_source_snapshot_seed_grammar_and_later_ready_root() {
    let context=CappedChainContext::new([143;32]); let source:Vec<_>=(0..8).map(|i|event(i,i)).collect();
    let mut p=CappedChainArchive::new(context,128).unwrap();
    let transcripts:Vec<_>=source.iter().map(|&v|p.append(v,|i,t|Some(old::seed(i,t))).unwrap()).collect();
    let mut rejected=0;
    for mode in 0..8 {
        let mut a=replay_before(context,&source,&transcripts,7); let mut bad=transcripts[7].clone(); let mut event=source[7];
        match mode {
            0=>bad.checkpoint.count=9,
            1=>{bad.seeds.pop();},
            2=>bad.seeds.push(bad.seeds[0]),
            3=>bad.seeds.reverse(),
            4=>bad.seeds[0].interval.start=0,
            5=>bad.checkpoint.root[0]^=1,
            6=>event.record[0]^=1,
            _=>event.key=source[0].key,
        }
        assert!(a.append(event,&bad).is_err()); assert_eq!(a.current(),Err(CappedArchiveError::Failed));
        assert_eq!(a.append(source[7],&transcripts[7]),Err(CappedArchiveError::Failed)); rejected+=1;
    }
    // A locally well-shaped but source-false snapshot descriptor is not an
    // audit certificate. Own-source replay recomputes and rejects its root.
    let mut e=p.latest(8,&key(0)).unwrap().0.endpoint; e.snapshot.hash[0]^=1;
    let mut bad=transcripts[7].clone(); bad.checkpoint=e.checkpoint(context).unwrap();
    let mut a=replay_before(context,&source,&transcripts,7);
    assert_eq!(a.append(source[7],&bad),Err(CappedArchiveError::RootMismatch)); rejected+=1;
    let other=CappedChainContext::new([144;32]); let mut a=CappedChainAudit::new(other).unwrap();
    assert_eq!(a.append(source[0],&transcripts[0]),Err(CappedArchiveError::RootMismatch)); rejected+=1;
    // Plain closures accept no spurious FullSet seed, using the auditor's own D.
    let mut hot=CappedChainArchive::new(context,128).unwrap(); let mut a=CappedChainAudit::new(context).unwrap();
    a.append(event(0,0),&hot.append(event(0,0),|_,_|None).unwrap()).unwrap();
    let mut bad=hot.append(event(1,0),|_,_|None).unwrap(); bad.seeds.push(transcripts[1].seeds[0]);
    assert_eq!(a.append(event(1,0),&bad),Err(CappedArchiveError::InvalidTranscript)); rejected+=1;
    // A different valid future seed can agree at closure but must disagree
    // when that exact interval enters the original published cover.
    let target=Interval{start:0,height:1}; let mut alternate=None;
    for t in 0..128 {
        let seed=old::seed(target,t); if seed==transcripts[1].seeds[0].seed {continue;}
        let mut keys=vec![source[0].key,source[1].key]; keys.sort();
        let mut job=PackedSetJob::new(keys,seed,PackedSetMode::Root).unwrap(); job.advance_graph(usize::MAX).unwrap();
        if !job.is_cyclic() {alternate=Some(seed);break;}
    }
    let mut altered=transcripts[1].clone(); altered.seeds[0].seed=alternate.unwrap();
    let mut a=replay_before(context,&source,&transcripts,1);
    assert_eq!(a.append(source[1],&altered).unwrap(),transcripts[1].checkpoint);
    assert_eq!(a.append(source[2],&transcripts[2]).unwrap(),transcripts[2].checkpoint);
    assert_eq!(a.append(source[3],&transcripts[3]),Err(CappedArchiveError::RootMismatch)); rejected+=1;
    assert!(p.latest(9,&key(0)).is_err()); assert!(p.source(8,8).is_err());
    assert!(p.extension(8,7).is_err()); assert!(p.suffix_absence(8,&key(100),9).is_err());
    eprintln!("capped eager audit rejection: malformed_or_false_transcripts={rejected} invalid_query_ranges=4 delayed_alternate_seed_agreements=2");
}

#[test]
fn capped_archive_failed_seed_and_unwind_keep_original_proofs_and_account_partial_jobs() {
    let context=CappedChainContext::new([143;32]);
    assert!(matches!(CappedChainArchive::new(context,0),Err(CappedArchiveError::InvalidTrials)));
    let interval=Interval{start:0,height:1}; let mut cyclic=None;
    for trial in 0..4096 {
        let seed=old::seed(interval,trial); let mut keys=vec![key(0),key(1)]; keys.sort();
        let mut job=PackedSetJob::new(keys,seed,PackedSetMode::Root).unwrap(); job.advance_graph(usize::MAX).unwrap();
        if job.is_cyclic() {cyclic=Some(seed);break;}
    }
    let cyclic=cyclic.expect("finite graph fixture must contain a two-edge cycle");
    for mode in 0..3 {
        let mut p=CappedChainArchive::new(context,1).unwrap();
        let old=p.append(event(0,0),|_,_|None).unwrap(); let proof=p.history(1,&key(0)).unwrap();
        let source=p.source(1,0).unwrap(); let extension=p.extension(0,1).unwrap();
        if mode==2 {
            assert!(catch_unwind(AssertUnwindSafe(||p.append(event(1,1),|_,_|panic!("capped seed test unwind")))).is_err());
        } else {
            let error=p.append(event(1,1),|_,_|if mode==0{None}else{Some(cyclic)}).unwrap_err();
            let expected=if mode==0{SetIntervalError::UnavailableSeed}else{SetIntervalError::TrialLimit};
            assert_eq!(error,CappedArchiveError::Kernel(SetChainArchiveError::Interval(expected)));
        }
        assert_eq!(p.current(),Err(CappedArchiveError::Failed));
        assert_eq!(p.append(event(1,1),|i,t|Some(old::seed(i,t))),Err(CappedArchiveError::Failed));
        assert_eq!(p.checkpoint(1).unwrap(),old.checkpoint); assert!(p.checkpoint(2).is_err());
        assert_eq!(p.transcript(1).unwrap().0,old);
        assert_eq!(p.history(1,&key(0)).unwrap().0,proof.0);
        assert_eq!(p.history(1,&key(0)).unwrap().1,proof.1);
        assert_eq!(p.source(1,0).unwrap(),source); assert_eq!(p.extension(0,1).unwrap(),extension);
        let w=p.work().chronology.intervals;
        assert_eq!(w.jobs,1); assert_eq!(w.completed,0); assert_eq!(w.seed_requests,1);
        assert!(w.prepare_steps>0); assert_eq!(w.trials,usize::from(mode==1));
        if mode==1 {assert_eq!(w.hashes,2);}
    }
    // Fail after a smaller future interval already completed. Original proofs
    // must still use immutable old slots despite the partially changed frontier.
    let mut p=CappedChainArchive::new(context,128).unwrap();
    for i in 0..37 {p.append(event(i,i),|i,t|Some(old::seed(i,t))).unwrap();}
    let query=p.history(37,&key(1)).unwrap(); let source=p.source(37,6).unwrap(); let extension=p.extension(17,37).unwrap();
    let transcript=p.transcript(37).unwrap();
    for i in 37..39 {p.append(event(i,i),|i,t|Some(old::seed(i,t))).unwrap();}
    let before=p.work().chronology.intervals;
    assert!(p.append(event(39,39),|i,t|if i.height==2{None}else{Some(old::seed(i,t))}).is_err());
    assert_eq!(p.current(),Err(CappedArchiveError::Failed));
    let after=p.work().chronology.intervals;
    assert_eq!(after.jobs-before.jobs,2); assert_eq!(after.completed-before.completed,1);
    assert_eq!(p.history(37,&key(1)).unwrap().0,query.0); assert_eq!(p.history(37,&key(1)).unwrap().1,query.1);
    assert_eq!(p.source(37,6).unwrap(),source); assert_eq!(p.extension(17,37).unwrap(),extension);
    assert_eq!(p.transcript(37).unwrap(),transcript); assert!(p.checkpoint(40).is_err());
    eprintln!("capped eager failure: missing_seed=2 cyclic_trial=1 caught_unwind=1 poisoned_current_or_append=7 original_proof_sets_preserved=4 invalid_trial_limit=1 partial_future_completed_jobs=1");
}
