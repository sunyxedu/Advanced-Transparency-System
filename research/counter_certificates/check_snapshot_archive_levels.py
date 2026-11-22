"""Compare actual detached hash archives with the entire per-level storage/work frontier."""

import argparse
from collections import Counter,defaultdict
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random

from check_snapshot_hash_archive import source_frames
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from snapshot_hash_archive import Archive,read
import snapshot_archive_levels as pricing
import snapshot_archive_wire as disk


def nondominated(raw):
    result={}
    least=None
    for s,t in sorted(set(raw)):
        if least is None or t<least:
            result[s]=least=t
    return result


def verify_all():
    rng=Random(672)
    tests=plans=restored=0
    for count in (25,73,159,461):
        a=Archive()
        rows=[i.to_bytes(4,'little') for i in range(count)]
        start=0
        epochs=[]
        while start<count:
            end=min(count,start+rng.randint(1,13))
            a.publish(end,[(rng.randrange(14),i,TreeHash.leaf(rows[i])) for i in range(start,end)])
            epochs.append(end)
            start=end
        queries=[]
        all_cost=Counter()
        for t,n in enumerate(epochs,1):
            qs=[]
            for _ in range(3):
                x,y=sorted((rng.randrange(n+1),rng.randrange(n+1)))
                qs.append((rng.randrange(20),x,y,bool(rng.randrange(2))))
            full=a.snapshot(t)
            proof=full.prove(qs,rows)
            queries.append((t,qs,proof))
            all_cost.update(pricing.intervals(full))
        space=pricing.weights(a)
        all_prices=[]
        for r in range(len(space)+1):
            for selected in combinations(range(len(space)),r):
                work=0
                for t,qs,proof in queries:
                    subset=a.snapshot(t,levels=set(selected))
                    assert subset.prove(qs,rows)==proof
                    work+=subset.hashes
                    tests+=1
                assert work==pricing.cost(all_cost,selected)
                all_prices.append((sum(space[h] for h in selected),work))
        front=pricing.frontier(all_cost,space)
        assert {s:w for s,w,_ in front}==nondominated(all_prices)
        for p in (0,1,2,4,9):
            score,levels=pricing.cheapest(all_cost,space,p,3)
            assert score==min(s*p+w*3 for s,w in all_prices)
            plans+=1
        archive,_=disk.save(a)
        offline=disk.load(archive,rows,sha256(archive).digest())
        for t,qs,proof in queries:
            assert offline.snapshot(t).prove(qs,rows)==proof
            restored+=1
    return dict(per_level_cold_reads=tests,priced_plans=plans,detached_restores=restored)


def real(root,out):
    import check_scaled_go_trace as source
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    import shared_window_codec as codec
    raw,_,labels,_,views,_,_=source.build(root,save=False)
    material=source_frames(raw,labels,CALENDAR)
    values={}
    full=Archive()
    for end,batch in zip(CALENDAR,material,strict=True):
        full.publish(end,batch)
    weights=pricing.weights(full)
    for name in ('previous-210','mixed-256','tip-single'):
        q=read_questions(codec.decode((root/name/'request').read_bytes()))
        groups=defaultdict(list)
        for i,n,h,k,lo,hi,last,aux in q:
            assert views[i].mapping==aux and hi<=n<=views[i].size
            groups[i].append((route(k),lo,hi,last))
        asks=Counter()
        expected={}
        for i,requests in groups.items():
            s=full.snapshot(i)
            expected[i]=s.prove(requests,raw)
            asks.update(pricing.intervals(s))
        frontier=pricing.frontier(asks,weights)
        examples=[]
        for index in sorted({0,len(frontier)//3,len(frontier)//2,len(frontier)-1}):
            size,work,levels=frontier[index]
            store=Archive(levels=levels)
            for end,batch in zip(CALENDAR,material,strict=True):
                store.publish(end,batch)
            assert store.storage()['sampled_words']==size and store.heads==full.heads
            blob,meta=disk.save(store)
            filename=out/f"{name}-{index}.archive"
            filename.write_bytes(blob)
            loaded=disk.load(filename.read_bytes(),raw,sha256(blob).digest())
            total=0
            for i,requests in groups.items():
                snapshot=loaded.snapshot(i)
                packet=snapshot.prove(requests,raw)
                assert packet==expected[i]
                assert read(full.heads[i],requests,packet)==read(loaded.heads[i],requests,packet)
                total+=snapshot.hashes
            assert total==work==pricing.cost(asks,levels)
            examples.append(dict(levels=levels,stored_words=size,total_query_hashes=work,**meta))
        values[name]=dict(queries=len(q),historical_views=len(groups),levels=weights,
                          all_masks=2**len(weights),nondominated=len(frontier),frontier=frontier,examples=examples)
    (out/'levels.json').write_text(json.dumps(values,sort_keys=True,indent=2)+'\n')
    return {k:(v['all_masks'],v['nondominated']) for k,v in values.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('test','go'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22'))
    p.add_argument('--source',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(verify_all() if a.action=='test' else real(a.source,a.out),sort_keys=True))
