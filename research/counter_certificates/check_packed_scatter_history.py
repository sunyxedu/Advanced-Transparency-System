"""Compare detached historical scatter files, exact cold range limits, and signatures on native ordered content."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter

from check_pascal_range_index import dataset
from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from packed_scatter_history import Archive,Writer,load,save
from range_archive_budget import Shapes
from snapshot_hash_archive import read


def repeated_positions(layout,t,ranks,records):
    snap=layout.snapshot(t)
    order=layout.order
    ids=[order.select(snap.head.count,i) for i in ranks]
    qs=[(k,pos,pos+1,False) for k,pos in [order.keys[i] for i in ids]]
    packet=snap.prove(qs,records,positive_only=True)
    assert read(snap.head,qs,packet)==tuple(((p,records[p]),) for _,p,_,_ in qs)
    return snap.hashes,packet


def tiny():
    rng=Random(807)
    checked=tiny_masks=0
    for n in (9,18,64,115,400):
        raw=[i.to_bytes(8,'big') for i in range(n)]
        labels=[{rng.randrange(12)} if i%8!=0 else {0,4,8} for i in range(n)]
        ends=[*range(3,n,4),n]
        frames=source_frames(raw,[[str(v).encode() for v in vals] for vals in labels],ends)
        for levels in ((),(2,4,7),tuple(range(20))):
            writer=Writer(cutoff=4,depths=levels)
            shapes=Shapes()
            shapes.collect(writer)
            slots=[list(writer.cells)]
            for t,frame in zip(ends,frames,strict=True):
                writer.publish(t,frame)
                slots.append([v.first if v is not None else None for v in writer.cells])
                shapes.collect(writer)
            data=save(Archive(writer,raw))
            detached=load(data,raw,sha256(data).digest())
            for t,head in enumerate(writer.heads):
                s=detached.snapshot(t)
                ids=[s.term_at(i) for i in range(s.capacity)]
                assert [detached.order.keys[v] if v is not None else None for v in ids]==slots[t]
                for _ in range(5):
                    a,b=sorted((rng.randrange(head.size+1),rng.randrange(head.size+1)))
                    k=detached.order.keys[rng.randrange(len(detached.order.keys))][0]
                    qs=[(k,a,b,bool(rng.randrange(2)))]
                    assert s.prove(qs,raw)==writer.snapshot(t).prove(qs,raw)
                    checked+=1
            cap,total=shapes.intervals(levels)
            for k in (1,2,3):
                worst,t,ranks=shapes.multiple(levels,k)
                assert repeated_positions(detached,t,ranks,raw)[0]==worst
                if k==1:
                    assert cap==worst
                if n==9:
                    actual=sum_cost=0
                    for t,h in enumerate(writer.heads):
                        for mask in range(1,1<<h.count):
                            runs=(mask&~(mask<<1)).bit_count()
                            if runs<=k:
                                indices=[j for j in range(h.count) if mask>>j&1]
                                fee,_=repeated_positions(detached,t,indices,raw)
                                actual=max(actual,fee);sum_cost+=fee;tiny_masks+=1
                    assert actual==worst and (k>1 or sum_cost==total)
    return dict(old_queries=checked,enumerated_masks=tiny_masks)


def real(case,end,destination):
    raw,labels,ends=dataset(case,end)
    frames=source_frames(raw,labels,ends)
    cutoff=4
    variants={'none':(), 'levels3':(2,5,8,11,14,17),'levels2':tuple(range(0,28,2)),'all':tuple(range(32))}
    results={}
    common=None
    for name,levels in variants.items():
        writer=Writer(cutoff,levels)
        shapes=Shapes();shapes.collect(writer)
        for size,frame in zip(ends,frames,strict=True):
            writer.publish(size,frame)
            if common is None:
                shapes.collect(writer)
        if common is None:
            common=shapes
        else:
            shapes=common
        live=Archive(writer,raw)
        blob=save(live)
        path=destination/(case+'-'+name+'.archive')
        path.write_bytes(blob)
        start=perf_counter()
        archive=load(path.read_bytes(),raw,sha256(blob).digest())
        rest=perf_counter()-start
        cap,total=shapes.intervals(levels)
        jobs={}
        for b in (1,2,4):
            maximum,t,ranks=shapes.multiple(levels,b)
            assert (b!=1 or cap==maximum)
            joins,packet=repeated_positions(archive,t,ranks,raw)
            assert joins==maximum
            jobs[b]=dict(maximum=maximum,attaining_epoch=t,selected=len(ranks))
        # Identical key windows and payloads across every archive's actual old version.
        request_checks=hashed=0
        rng=Random(704)
        for t in range(1,len(ends)+1,max(1,len(ends)//11)):
            h=archive.heads[t]
            q=[]
            for _ in range(7):
                key=archive.order.keys[rng.randrange(len(archive.arrivals))][0]
                a,b=sorted((rng.randrange(h.size+1),rng.randrange(h.size+1)))
                q.append((key,a,b,bool(rng.randrange(2))))
            current=archive.snapshot(t)
            value=current.prove(q,raw)
            assert value==writer.snapshot(t).prove(q,raw) and len(read(h,q,value))==len(q)
            hashed+=current.hashes
            request_checks+=len(q)
        result=dict(snapshot_count=len(archive.heads),tuples=len(archive.arrivals),file_bytes=len(blob),
            distinct_hash_bytes=len(blob)-16-int.from_bytes(blob[8:16],'big'),events=sum(map(len,archive.events.values())),
            dated_hash_rows=sum(map(len,archive.saved.values())),restore_seconds=rest,sampled_joins=hashed,
            feasible_key_requests=request_checks,native_layout_root=archive.heads[-1].digest.hex(),
            all_single_intervals=sum(h.count*(h.count+1)//2 for h in archive.heads),total_single_interval_work=total,
            total_published_joins=sum(w['internal_hashes'] for w in writer.work),
            physical_slot_placements=sum(w['placed_rows'] for w in writer.work),shape_terms=len(shapes.nodes),
            batches=jobs,sha256=sha256(blob).hexdigest())
        results[name]=result
    file=destination/(case+'-scatter.json')
    file.write_text(json.dumps(results,sort_keys=True,indent=2)+'\n')
    return {k:(v['file_bytes'],v['batches'][1]['maximum']) for k,v in results.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('test','go','sabre','large'))
    p.add_argument('--end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/history-layout-2026-11-22/scatter'))
    a=p.parse_args()
    a.out.mkdir(exist_ok=True,parents=True)
    print(json.dumps(tiny() if a.case=='test' else real(a.case,a.end,a.out),sort_keys=True))
