"""Compare horizon-free, finite-excess and uniform chronological trees on the same original occurrence history."""

import argparse
from bisect import bisect_right
from collections import defaultdict
from copy import copy
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from age_biased_catalogue import AgeCatalogue,geometry
import check_shared_window_service as shared
from check_snapshot_hash_archive import source_frames
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
from omega_age_catalogue import OmegaCatalogue,omega_geometry,omega_length,omega_root
from original_extension_indexes import build_case
from pascal_range_index import exact_height
from price_online_range_covers import answer_hashes
from rank_page_cover import split_size
import shared_window_codec as codec
from snapshot_hash_archive import Archive
from validity_history import Event,Gap,History,Nodes,verify_points
import validity_window_packet as packet


def depths(n,scheme):
    out=[]
    def walk(a,e,d):
        if a+1==e:
            out.append(d)
        else:
            k=a+split_size(e-a) if scheme is True else scheme.split(a,e)
            walk(a,k,d+1)
            walk(k,e,d+1)
    walk(0,n,0)
    return out


def normal(qs):
    return [(route(q[3]),q[4],q[5],q[6]) for q in qs]


def bind_old(case,end,s,m,index):
    folder=Path('tmp/age-validity-2026-11-22')
    proof=folder/case/str(end)/'bh/receipt'
    if not proof.is_file():
        return None
    image=(folder/'approved/age_validity_source.id').read_text().strip()
    base=bytes.fromhex(Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip())
    j=verified_journal(s.host,image,proof)
    r=Reader(j)
    assert r.take(8)==b'AVclm001' and r.number(1)==r.number(1)==0 and r.take(32)==base and r.take(32)==m.policy
    cut=m.cuts[-1]
    assert (r.number(4),r.number(8),r.take(32),r.take(32))==(cut.epoch,cut.size,cut.raw,cut.chain)
    assert (r.number(4),r.number(4),r.number(8),r.take(32))==(cut.count,len(index.keys),len(index.objects),index.root)
    refs=tuple((r.take(32),r.take(32)) for _ in range(r.number(1)))
    r.done()
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        flat.bind_authorities(kind,s.trust,s.images[kind],prior,m.policy,cut,refs,s.signature,s.notes)
    return sha256(proof.read_bytes()).hexdigest()


def evaluate(index,ends,raw,sets,*,reserved=False):
    from reserved_age_catalogue import ReservedCatalogue,reserved_geometry,reserved_root
    d=Gap(None,None,0,0).digest()
    writers={'omega':OmegaCatalogue([d]),'finite':AgeCatalogue([d]),
             'uniform':AgeCatalogue([d],mass_run=lambda i:(0,1<<64))}
    if reserved:
        writers['reserved']=ReservedCatalogue([d])
    totals={k:0 for k in writers}
    by_pos=defaultdict(list)
    for p,changed,new in index.edits:
        by_pos[p].append((changed,new))
    events=[]
    current=[d]
    prior=0
    for epoch,end in enumerate(ends):
        adds=[]
        changes={}
        old=len(current)
        for p in range(prior,end):
            for edits,fresh in by_pos[p]:
                for i,h in edits:
                    if i<old:
                        changes[i]=h
                        current[i]=h
                    else:
                        adds[i-old]=h
                adds.extend(fresh)
        current.extend(adds)
        n=len(current)
        shapes={'omega':omega_geometry(n),'finite':geometry(n),'uniform':True}
        if reserved:
            shapes['reserved']=reserved_geometry(n)
        row={}
        for k,a in writers.items():
            h=a.publish(end,adds,rewrite=changes)
            work=a.last_work
            totals[k]+=work['native_joins'] if k=='reserved' else work['perfect_joins']+work['tail_joins']
            selected=sorted({0,n//3,n//2,n-1})
            verify_points(n,shapes[k],{i:current[i] for i in selected},a.prove_many(selected),h.digest)
            if len(ends)<=12 or epoch in (0,2,len(ends)//2,len(ends)-1):
                static=Nodes(current,shapes[k])
                assert static.root==h.digest
                if k=='omega':
                    assert omega_root(current)==h.digest
                if k=='reserved':
                    assert reserved_root(current)==h.digest
            row[k]=dict(root=h.digest.hex(),**work)
        events.append(dict(raw_size=end,certificates=n,work=row))
        prior=end
    assert current==[o.digest() for o in index.objects]
    count=len(current)
    variants={}
    leaves={}
    shapes={'omega':omega_geometry(count),'finite':geometry(count),'uniform':True}
    if reserved:
        shapes['reserved']=reserved_geometry(count)
    for k,shape in shapes.items():
        v=copy(index)
        v.uniform=shape
        v.tree=Nodes(current,shape)
        v.root=v.tree.root
        assert v.root==writers[k].head.digest
        variants[k]=v
        leaves[k]=depths(count,shape)
    if reserved:
        assert all(v<=min(omega_length(max(1,(i+2)//3))+2,(count-1).bit_length()+3)
                   for i,v in enumerate(leaves['reserved']))
    by_old={k:[0]*(ends[-1]+1) for k in variants}
    for i,obj in enumerate(index.objects):
        if isinstance(obj,Event):
            first=obj.pos+1
        else:
            low=-1 if obj.low is None else obj.low
            high=1<<256 if obj.high is None else obj.high
            if high<=low+1:
                continue
            first=max(1,obj.start)
        if obj.until and first>=obj.until:
            continue
        for name in variants:
            by_old[name][first]=max(by_old[name][first],leaves[name][i])
    pos=sorted(p for _,p,_ in index.rows)
    depth_at=[]
    old_excess=0
    for t in range(1,ends[-1]+1):
        for v in by_old.values():
            v[t]=max(v[t],v[t-1])
        entries=bisect_right(pos,t-1)
        assert by_old['omega'][t]<=omega_length(max(1,entries))+2
        assert by_old['finite'][t]<=exact_height(entries)+geometry(count).excess
        if reserved:
            assert by_old['reserved'][t]<=min(omega_length(max(1,entries))+2,(count-1).bit_length()+3)
        old_excess=max(old_excess,by_old['omega'][t]-omega_length(max(1,entries)))
        if t in ends or not t&(t-1):
            depth_at.append(dict(raw_cut=t,postings=entries,omega_budget=omega_length(max(1,entries)),
                                 **{k:v[t] for k,v in by_old.items()}))
    priced={}
    for label,(q,truth) in sets.items():
        report={}
        for name,v in variants.items():
            proof=packet.build(v,q,raw)
            wire,_=codec.encode(proof)
            answers=packet.read(count,v.root,v.uniform,q,codec.decode(wire),ends[-1])
            assert answer_hashes(answers)==truth
            depths_q=[leaves[name][v.find(k,hi)[0]] for k,lo,hi,last in q if lo<hi]
            report[name]=dict(wire=len(wire),hidden=len(proof[3])//32,opened=len(proof[1]),
                              point_median=median(depths_q) if depths_q else 0,max_point=max(depths_q,default=0))
        priced[label]=report
    return dict(raw_size=ends[-1],postings=len(index.rows),certificates=count,
                actual_all_cutoff_omega_excess=old_excess,total_internal_joins=totals,workloads=priced,
                all_issued_transitions=events,old_routed_key_worst=depth_at)


def small(case,end,*,reserved=False):
    s=build_case(case,end)
    m=flat.Material(s,Archive())
    store=History(sorted(row for batch in m.records for row in batch))
    signed=bind_old(case,end,s,m,store)
    qs=s.requests['ordinary']
    gold=shared.load(s.graph,'answers')
    sets={}
    for name,(ids,extra) in shared.workloads(s,case).items():
        if ids is None:
            sets[name]=normal(extra),answer_hashes(shared.wanted(s,extra))
        else:
            sets[name]=normal([qs[i] for i in ids]),[gold[i] for i in ids]
    result=evaluate(store,[c.size for c in m.cuts[1:]],s.raw,sets,reserved=reserved)
    result['verified_original_AV_receipt_sha256']=signed
    return result


def big(*,reserved=False):
    import check_scaled_go_trace as source
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    folder=Path('tmp/go-scaled-direct-2026-11-22')
    raw,tree,labels,bank,views,_,_=source.build(folder,save=False)
    del bank
    frames=source_frames(raw,labels,CALENDAR)
    idx=History(sorted(row for frame in frames for row in frame))
    sets={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        q=read_questions(codec.decode((folder/name/'request').read_bytes()))
        assert all(tree.at(r[1]).root==r[2] and views[r[0]].mapping==r[-1] for r in q)
        sets[name]=normal(q),caps.decode((folder/name/'golden').read_bytes())
    result=evaluate(idx,CALENDAR,raw,sets,reserved=reserved)
    result['held_original_application_cuts']=[0,16,20,128]
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int,nargs='?')
    p.add_argument('--reserved',action='store_true')
    p.add_argument('--out',type=Path,default=Path('tmp/age-adaptive-covers-2026-11-22'))
    a=p.parse_args()
    result=big(reserved=a.reserved) if a.case=='large' else small(a.case,a.end,reserved=a.reserved)
    a.out.mkdir(parents=True,exist_ok=True)
    file=a.out/(a.case+str(a.end or '')+('-reserved' if a.reserved else '-omega')+'.json')
    file.write_text(json.dumps(result,sort_keys=True)+'\n')
    print(file)
