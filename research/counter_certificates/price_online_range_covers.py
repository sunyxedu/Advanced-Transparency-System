"""Price causal native covers, their source-transition evidence, and actual old fixed-key sessions."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path

import check_shared_window_service as shared
from check_snapshot_hash_archive import source_frames
from compact_snapshot_hash import compact
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from online_range_covers import OnlineRangeCovers
from original_extension_indexes import build_case
from pascal_chunk_archive import ChunkArchive,ChunkView,Frozen
from pascal_packed_archive_link import build as equality,read as verify_equality
from pascal_range_index import Layout
from phase_range_cache import Retrospective
from rfc_catalog_query import consistency_path,verify_consistency
import shared_window_codec as codec
from snapshot_hash_archive import Archive,read
from sorted_batch_edit import generate,verify


def normalize(raw_questions):
    return [(q[1],(route(q[3]),q[4],q[5],q[6])) for q in raw_questions]


def answer_hashes(answers):
    seen={}
    for a in answers:
        if a not in seen:
            seen[a]=sha256(caps.encode(a)).digest()
    return [seen[a] for a in answers]


def shape(n,cache):
    def combine(l,r):
        if l is None or r is None:
            return l or r
        return max(1+l[0],r[0]),max(l[1],1+r[1]),max(l[2]+1,r[2]+1,l[1]+r[0])
    if n is None:
        return (0,0,0)
    if n.digest not in cache:
        if isinstance(n,Frozen):
            def chosen(v):
                if v.left is None:
                    return (0,0,0) if n.cells[v.first] is not None else None
                return combine(chosen(v.left),chosen(v.right))
            result=chosen(n.plan.root)
        else:
            result=combine(shape(n.left,cache),shape(n.right,cache)) if n.left is not None else (0,0,0)
        cache[n.digest]=result
    return cache[n.digest]


def session(questions,selector,raw):
    buckets={}
    for i,(pin,q) in enumerate(questions):
        view=selector(pin,q)
        key=view.head.size,view.head.digest
        if key not in buckets:
            if isinstance(view,ChunkView):
                view=ChunkView(view.archive,view.head)
            buckets[key]=view,[]
        buckets[key][1].append((i,q))
    body=[]
    public={}
    hidden=joins=source_joins=0
    for key,(v,items) in sorted(buckets.items()):
        qs=[q for _,q in items]
        plain=v.prove(qs,raw)
        hidden+=sum(isinstance(t,list) and t[0]==0 for t in plain[1])
        joins+=sum(t==2 for t in plain[1])
        source_joins+=getattr(v,'reconstruction_joins',0)
        body.append([key[0],compact(v.head,qs,plain)])
        public[key[0]]=v.head,items
    wire,_=codec.encode([b'OCquery1',body])
    tag,decoded=codec.decode(wire)
    assert tag==b'OCquery1' and len(decoded)==len(public)
    out=[None]*len(questions)
    for size,packet in decoded:
        head,items=public.pop(size)
        got=read(head,[q for _,q in items],packet)
        for (i,_),answer in zip(items,got,strict=True):
            out[i]=answer
    assert not public and all(x is not None for x in out)
    return out,dict(wire=len(wire),roots=len(body),hidden=hidden,verifier_joins=joins,
                    cold_chunk_internal_joins=source_joins,root_raw_sizes=[v[0] for v in body])


def alternatives(writer,base,ungrouped,retro,questions,gold,raw):
    ends=[h.size for h in base.heads]
    upper=max((q[2] for _,q in questions),default=0)
    latest_pin=max((n for n,_ in questions),default=0)
    controls={
        'band_raw_pin':lambda n,q:writer.cover_for(n).view,
        'band_window_end':lambda n,q:writer.cover_for(q[2]).view,
        'band_one_first_pin':lambda n,q:writer.cover_for(latest_pin).view,
        'band_one_first_window':lambda n,q:writer.cover_for(upper).view,
        'legacy_first_per_window':lambda n,q:base.snapshot(bisect_left(ends,q[2])),
        'legacy_one_first':lambda n,q:base.snapshot(bisect_left(ends,upper)),
        'legacy_latest':lambda n,q:base.snapshot(len(ends)-1),
        'standard_chunk_latest':lambda n,q:ungrouped.snapshot(0),
        'retrospective_first_per_window':lambda n,q:retro.snapshot(bisect_left(ends,q[2])),
        'retrospective_one_first':lambda n,q:retro.snapshot(bisect_left(ends,upper)),
    }
    prices={}
    for name,select in controls.items():
        out,metric=session(questions,select,raw)
        assert answer_hashes(out)==gold
        prices[name]=metric
    return prices


def source_receipts(data,material,base,case,end):
    folder=Path('tmp/flat-sorted-source-2026-11-22')
    image=(folder/'approved/flat_sorted_source.id').read_text().strip()
    sealed=folder/(case+str(end))/'receipt'
    held={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(data.host,data.images[kind],data.receipts[kind])
        ctx=flat.cold(kind,data.trust,image,sealed,data.images[kind],prior,data.signature,data.host,data.notes)
        for i,h in enumerate(base.heads):
            proof=data.ordinary.issuance(i) if kind=='ordinary' else data.grouped.issued(i)
            cut=flat.read_native_cut(ctx,*material.opening(i),proof)
            assert (h.size,h.count,h.digest)==(cut.size,cut.count,cut.digest)
            if i in held:
                assert held[i]==cut
            held[i]=cut
    return held,sha256(sealed.read_bytes()).hexdigest()


def evaluate(case,ends,frames,raw,base,issued,workloads,pins,held=None):
    event_rows=[]
    current_frame=()
    allrows=[]
    live_ref=None
    shapes={}
    def audit(e):
        nonlocal live_ref
        a,b=e.before.head,e.after.head
        if live_ref is not None:
            assert (a.size,a.count,a.digest)==live_ref
        details=dict(kind=e.kind,old_raw=a.size,new_raw=b.size,old_n=a.count,new_n=b.count,
                     band=e.band,issuer_end=e.issuer_end,root=b.digest.hex(),
                     actual_worst_hidden=shape(b.page,shapes)[2])
        if e.kind=='freeze':
            rows=[r for r in allrows if r[1]<b.size]
            assert Layout(rows,mode='exact').digest==b.digest
            assert details['actual_worst_hidden']==e.band
            if held is not None:
                wire=equality(e.before,e.after)
                assert verify_equality(a,wire)==(b.count,b.digest)
                details['same_source_bytes']=len(wire)
        else:
            if held is not None:
                assert set(e.rows)=={r for r in current_frame if a.size<=r[1]<b.size}
                wire=generate(e.before,e.after,e.rows)
                assert verify(a,b.size,e.rows,wire)==(b.count,b.digest)
                details['edit_bytes']=len(wire)
            live_ref=b.size,b.count,b.digest
        event_rows.append(details)
    writer=OnlineRangeCovers(on_step=audit)
    ordinary_chunk=ChunkArchive()
    issue_reports=[]
    vanilla_joins=0
    initial,gold=issued(0,0)
    if initial:
        out,metric=session(initial,lambda n,q:writer.cover_for(n).view,raw)
        assert answer_hashes(out)==gold
        issue_reports.append(dict(raw_size=0,postings=0,band=0,verified_immediate_questions=len(initial),immediate=metric))
    for i,(size,frameset) in enumerate(zip(ends,frames,strict=True),1):
        current_frame=frameset
        allrows.extend(frameset)
        result=writer.publish(size,frameset,pin=pins[i-1])
        un=ordinary_chunk.publish(size,frameset)
        vanilla_joins+=ordinary_chunk.work.pop()['internal_hashes']
        ordinary_chunk.heads[:]=[un]
        report=dict(raw_size=size,postings=result.head.count,band=result.band)
        assert len(writer.chunk.heads)==1 and not writer.chunk.work
        if held is not None:
            source=generate(base.snapshot(i-1),base.snapshot(i),frameset)
            assert verify(held[i-1],size,frameset,source)==(held[i].count,held[i].digest)
            linked=equality(base.snapshot(i),writer.current)
            assert verify_equality(held[i],linked)==(result.head.count,result.head.digest)
            report.update(authenticated_original_edit_bytes=len(source),active_from_original_bytes=len(linked))
        questions,gold=issued(i,size)
        if questions:
            out,metric=session(questions,lambda n,q:writer.cover_for(n).view,raw)
            assert answer_hashes(out)==gold
            report.update(verified_immediate_questions=len(questions),immediate=metric)
        issue_reports.append(report)
    active={}
    retro=Retrospective(ends,frames)
    for name,(questions,gold) in workloads.items():
        active[name]=alternatives(writer,base,ordinary_chunk,retro,questions,gold,raw)
    live_storage=writer.chunk.storage()
    endpoint,sealing=writer.seal()
    sealed={}
    for name,(questions,gold) in workloads.items():
        out,metric=session(questions,lambda n,q:writer.cover_for(n).view,raw)
        assert answer_hashes(out)==gold
        sealed[name]=metric
    return dict(case=case,raw_records=ends[-1],postings=endpoint.head.count,
                bound_ordinary_and_grouped=held is not None,issued=issue_reports,events=event_rows,
                final_active_bodies=active,final_sealed_bodies=sealed,
                source_issuer_ledger=len(writer.ledger),terminal_seal=sealing,
                issuer_pin_sha256=sha256(caps.encode([r.pin for r in writer.ledger])).hexdigest(),
                closed_roots=[(v.head.size,v.head.count,v.band) for v in writer.closed],
                stored_closed_internal=sum(max(0,v.head.count-1) for v in writer.closed),
                total_closed_leaf_references=sum(v.head.count for v in writer.closed),
                active_joins=sum(w['active_joins'] for w in writer.work),
                freeze_joins_before_terminal=sum(w['freeze_joins'] for w in writer.work),
                original_leaf_hashes=sum(w['fresh_leaf_hashes'] for w in writer.work),
                active_steps=sum(w['live_steps'] for w in writer.work),
                live_storage_before_terminal=live_storage,
                standard_chunk_publication_joins=vanilla_joins,
                legacy_full_history_publication_joins=sum(w['internal_hashes'] for w in base.work),
                retrospective_publication_joins=sum(w['fallback_joins']+w['dense_joins'] for w in retro.work),
                largest_observed_open_excess=max((z['actual_worst_hidden']-z['band'] for z in event_rows if z['kind']=='advance'),default=0),
                exact_whole_rebuild_joins_per_original_release=sum(max(0,h.count-1) for h in base.heads),
                sum_native_edit_bytes=sum(v.get('edit_bytes',0) for v in event_rows) if held else None,
                sum_native_freeze_bytes=sum(v.get('same_source_bytes',0) for v in event_rows) if held else None)


def small(case,end):
    s=build_case(case,end)
    b=Archive()
    m=flat.Material(s,b)
    held,receipt=source_receipts(s,m,b,case,end)
    old=s.requests['ordinary']
    gold=shared.load(s.graph,'answers')
    by_epoch=defaultdict(list)
    for j,q in enumerate(old):
        by_epoch[q[0]].append(j)
    for i,n,h,issuer in {(q[0],q[1],q[2],q[-1]) for q in old}:
        cut=held[i]
        assert s.views['ordinary'][i].mapping==issuer
        verify_consistency(n,cut.size,h,cut.raw,consistency_path(s.tree.at(cut.size),n))
    def now(i,size):
        ids=by_epoch[i]
        return normalize([old[j] for j in ids]),[gold[j] for j in ids]
    sets={}
    for name,(ids,extra) in shared.workloads(s,case).items():
        if ids is not None:
            sets[name]=normalize([old[j] for j in ids]),[gold[j] for j in ids]
        else:
            sets[name]=normalize(extra),answer_hashes(shared.wanted(s,extra))
    # The actual extended-tail one-hit and absence have not been subsumed into the original 128 sessions.
    tail=by_epoch[len(m.frames)]
    tail_ids=[j for j in tail if old[j][4]>=128 and old[j][5]==end]
    if tail_ids:
        sets['new-tail-sample']=normalize([old[j] for j in tail_ids[:8]]),[gold[j] for j in tail_ids[:8]]
    pins=[[c.raw,s.views['ordinary'][i].mapping,s.views['grouped'][i].root] for i,c in enumerate(m.cuts) if i]
    r=evaluate(case,[x.size for x in m.cuts[1:]],m.records,s.raw,b,now,sets,pins,held)
    r['original_BH_receipt_sha256']=receipt
    return r


def large():
    import check_scaled_go_trace as inputs
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    directory=Path('tmp/go-scaled-direct-2026-11-22')
    raw,tree,labels,bank,views,_,_=inputs.build(directory,save=False)
    del bank
    frames=source_frames(raw,labels,CALENDAR)
    base=Archive()
    for end,items in zip(CALENDAR,frames,strict=True):
        base.publish(end,items)
    sets={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        q=read_questions(codec.decode((directory/name/'request').read_bytes()))
        assert all(tree.at(x[1]).root==x[2] and views[x[0]].mapping==x[-1] for x in q)
        sets[name]=normalize(q),caps.decode((directory/name/'golden').read_bytes())
    first=next(r for batch in frames for r in batch)
    def now(i,size):
        if not i:
            return [(0,(0,0,0,False))],[sha256(caps.encode(())).digest()]
        r=frames[i-1][-1] if frames[i-1] else first
        k,p,_=r
        q=[(size,(k,p,p+1,False)),(size,(k,p,p+1,True))]
        result=((p,raw[p]),)
        return q,[sha256(caps.encode(result)).digest()]*2
    pins=[[tree.at(size).root,views[i].mapping] for i,size in enumerate(CALENDAR,1)]
    r=evaluate('go49152',CALENDAR,frames,raw,base,now,sets,pins)
    r['held_original_experimental_sizes']=[0,16,20,128]
    return r


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre','large'))
    parser.add_argument('end',type=int,nargs='?')
    parser.add_argument('--output',type=Path,default=Path('tmp/online-range-covers-2026-11-22'))
    args=parser.parse_args()
    result=large() if args.case=='large' else small(args.case,args.end)
    args.output.mkdir(parents=True,exist_ok=True)
    file=args.output/(args.case+str(args.end or '')+'.json')
    file.write_text(json.dumps(result,sort_keys=True)+'\n')
    print(file)
