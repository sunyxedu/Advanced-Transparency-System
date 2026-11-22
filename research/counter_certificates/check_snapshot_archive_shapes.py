"""Check all point targets, batched maxima and the storage frontier of the historical archive."""

import argparse
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random

from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from snapshot_archive_levels import frontier,weights
from snapshot_archive_shapes import Shapes
import snapshot_archive_wire as disk
from snapshot_hash_archive import Archive,read


def witness(archive,all_pages,epoch,ranks,raw,levels,expected):
    old=all_pages.snapshot(epoch)
    q=[(key,pos,pos+1,False) for key,pos in (old.select(p) for p in ranks)]
    current=archive.snapshot(epoch) if levels is None else archive.snapshot(epoch,levels=levels)
    proof=current.prove(q,raw,positive_only=True)
    assert current.hashes==expected
    assert read(old.head,q,proof)==tuple(((p,raw[p]),) for _,p,_,_ in q)


def test():
    rng=Random(291)
    queries=batches=0
    for n in (7,9,13,18,34,72):
        archive=Archive()
        raw=[i.to_bytes(4,'big') for i in range(n)]
        keys=[rng.randrange(1,n//2+1) for _ in raw]
        for i,x in enumerate(raw):
            archive.publish(i+1,[(keys[i],i,TreeHash.leaf(x))])
        shapes=Shapes(archive)
        for mask in range(1<<len(archive.level_pages)):
            levels={h for h in archive.level_pages if mask>>h&1}
            maximum,total,t,rank=shapes.singles(levels)
            counts=[]
            for epoch in range(1,n+1):
                for j in range(epoch):
                    snap=archive.snapshot(epoch,levels=levels)
                    snap.prove([(keys[j],j,j+1,True)],raw,positive_only=True)
                    counts.append(snap.hashes)
                    queries+=1
            assert (maximum,total)==(max(counts),sum(counts))
            witness(archive,archive,t,[rank],raw,levels,maximum)
            profiles=shapes.batches(levels,5)
            for k in range(1,6):
                t,ranks,c=shapes.batch_witness(profiles,k)
                witness(archive,archive,t,ranks,raw,levels,c)
                if n<=13:
                    qmax=0
                    for epoch in range(k,n+1):
                        for chosen in combinations(range(epoch),k):
                            snap=archive.snapshot(epoch,levels=levels)
                            snap.prove([(keys[j],j,j+1,False) for j in chosen],raw,positive_only=True)
                            qmax=max(qmax,snap.hashes)
                            batches+=1
                    assert qmax==c
    return dict(independent_points=queries,independent_batches=batches)


def real(src,out):
    import check_scaled_go_trace as sources
    from scaled_go_direct_source import CALENDAR
    raw,_,labels,_,_,_,_=sources.build(src,save=False)
    events=source_frames(raw,labels,CALENDAR)
    archive=Archive()
    for n,batch in zip(CALENDAR,events,strict=True):
        archive.publish(n,batch)
    shapes=Shapes(archive)
    space=weights(archive)
    records=sum(h.count for h in archive.heads)
    examined=[]
    for mask in range(1<<len(space)):
        levels=frozenset(h for h in range(len(space)) if mask>>h&1)
        worst,total,t,q=shapes.singles(levels)
        examined.append((sum(space[h] for h in levels),worst,total,t,q,sorted(levels)))
    pareto=[]
    for row in sorted(examined):
        if not pareto or row[1]<pareto[-1][1]:
            pareto.append(row)
    examples=[]
    ids=sorted({0,len(pareto)//4,len(pareto)//2,len(pareto)-1})
    for i in ids:
        size,maximum,total,epoch,q,levels=pareto[i]
        target=Archive(levels=levels)
        for n,b in zip(CALENDAR,events,strict=True):
            target.publish(n,b)
        blob,report=disk.save(target)
        file=out/f"minimax-{i}.archive"
        file.write_bytes(blob)
        server=disk.load(file.read_bytes(),raw,sha256(blob).digest())
        witness(server,archive,epoch,[q],raw,None,maximum)
        batch=shapes.batches(set(levels),8)
        several={}
        for k in (2,4,8):
            t,indices,c=shapes.batch_witness(batch,k)
            witness(server,archive,t,indices,raw,None,c)
            several[k]=c
        examples.append(dict(stored_words=size,max_hashes=maximum,total_hashes=total,levels=levels,
                             witness_epoch=epoch,witness_rank=q,max_batch_hashes=several,**report))
    result=dict(raw_records=len(raw),original_occurrences=archive.heads[-1].count,calendars=len(CALENDAR),
                all_single_requests=records,abstract_shapes=len(shapes.nodes),assessed_level_sets=len(examined),
                pareto=pareto,examples=examples)
    (out/'minimax.json').write_text(json.dumps(result,indent=2)+'\n')
    return {k:v for k,v in result.items() if k not in ('pareto','examples')}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('test','large'))
    p.add_argument('--src',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22'))
    args=p.parse_args()
    print(json.dumps(test() if args.action=='test' else real(args.src,args.out),sort_keys=True))
