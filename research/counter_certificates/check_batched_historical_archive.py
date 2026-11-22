"""Test cold-work expectations, tagged-target bounds and an all-batch archive with real native witnesses."""

import argparse
from functools import cache
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random

from batched_historical_archive import certified,exact,guaranteed_levels
from check_snapshot_archive_shapes import witness
from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from snapshot_archive_shapes import Shapes
from snapshot_hash_archive import Archive
import snapshot_archive_wire as disk


def probabilities(n,tree,saved,k):
    """Exact integer numerators for IID k draws, including coincident target leaves."""
    @cache
    def size(v):
        return 1 if isinstance(v,int) else size(v[0])+size(v[1])
    @cache
    def cold(v):
        return 0 if isinstance(v,int) or v in saved else 1+cold(v[0])+cold(v[1])
    def frontier(v):
        if isinstance(v,int):
            return []
        result=[]
        for c in v:
            if c in saved or isinstance(c,int):
                result.append((c,1))
            else:
                result.extend((x,d+1) for x,d in frontier(c))
        return result
    def bound(v):
        if isinstance(v,int):
            return 0
        ends=frontier(v)
        s=size(v)
        fee=sum(size(c)*(len(ends)-1-d) for c,d in ends)
        hit=k*(n-s)**(k-1)*fee if 2*k*s<=n else 0
        return hit+sum(bound(c) for c,_ in ends)
    def expectation(v):
        if isinstance(v,int):
            return 0
        return sum(cold(c)*((n-size(c))**k-(n-size(v))**k)+expectation(c) for c in v)
    def enumerated(v,q):
        if not q:
            return cold(v)
        if isinstance(v,int):
            return 0
        lo=min_label(v[1])
        return enumerated(v[0],{p for p in q if p<lo})+enumerated(v[1],{p for p in q if p>=lo})
    @cache
    def min_label(v):
        return v if isinstance(v,int) else min_label(v[0])
    by_size={j:0 for j in range(1,min(k,n)+1)}
    for j in by_size:
        by_size[j]=sum(enumerated(tree,set(q)) for q in combinations(range(n),j))
    # Number of ordered surjections from k draws to a specified j-element subset.
    from math import comb
    exact_sum=sum(h*sum((-1)**(j-a)*comb(j,a)*a**k for a in range(j+1)) for j,h in by_size.items())
    assert bound(tree)<=expectation(tree)==exact_sum
    return expectation(tree),bound(tree)


def test():
    from check_archive_lifetime_bound import trees
    rng=Random(7193)
    checked=positive=0
    for n in (2,3,4,5,6,8,13,24):
        if n<=6:
            shapes=trees(0,n)
        else:
            def shape(start,width):
                if width==1:
                    return start
                m=rng.randrange(1,width)
                return shape(start,m),shape(start+m,width-m)
            shapes=[shape(0,n) for _ in range(20)]
        for tree in shapes:
            inside=[]
            todo=[tree]
            while todo:
                t=todo.pop()
                if isinstance(t,tuple):
                    inside.append(t)
                    todo.extend(t)
            masks=range(1<<len(inside)) if n<=5 else [rng.randrange(1<<len(inside)) for _ in range(6)]
            for mask in masks:
                kept={x for i,x in enumerate(inside) if mask>>i&1}
                for k in range(1,min(4,n)+1):
                    _,b=probabilities(n,tree,kept,k)
                    checked+=1
                    positive+=bool(b)
    native=small=0
    for size in (8,24,59,121):
        raw=[i.to_bytes(4,'big') for i in range(size)]
        full=Archive()
        for p in range(0,size,7):
            stop=min(p+7,size)
            full.publish(stop,[(rng.randrange(12),i,TreeHash.leaf(raw[i])) for i in range(p,stop)])
        shape=Shapes(full)
        for k in (1,2,5,9,size):
            for limit in (0,3,10,30,75,size):
                kept,price=guaranteed_levels(size,len(full.heads)-1,max(full.level_pages),k,limit)
                w,t,selected=exact(shape,kept,k)
                assert w<=min(limit,price['guarantee']) and w<=certified(shape,kept,k)
                witness(full,full,t,selected,raw,kept,w)
                native+=1
            for _ in range(6):
                subset={h for h in full.level_pages if rng.randrange(2)}
                worst,_,_=exact(shape,subset,k)
                assert worst<=certified(shape,subset,k)
                small+=1
    return dict(tree_cache_batch_comparisons=checked,strictly_positive_tagged_bounds=positive,
                actual_attaining_schedules=native,cardinality_dual_comparisons=small)


def real(src,out):
    import check_scaled_go_trace as source
    from scaled_go_direct_source import CALENDAR
    raw,_,labels,_,_,_,_=source.build(src,save=False)
    events=source_frames(raw,labels,CALENDAR)
    full=Archive()
    for end,batch in zip(CALENDAR,events,strict=True):
        full.publish(end,batch)
    shapes=Shapes(full)
    horizon=len(full.terms)
    from snapshot_archive_levels import weights
    space=weights(full)
    result=[]
    for k,budget in ((1,1000),(4,96),(8,512),(32,2048),(128,4000),(512,6000),(horizon,1000),(horizon,horizon)):
        levels,proof=guaranteed_levels(horizon,len(CALENDAR),max(full.level_pages),k,budget)
        other=[frozenset(levels)]
        # Data-aware competing layouts omit expensive upper levels. Keep the same algebraic <=k guarantee.
        for stride,top in ((2,4),(2,6),(2,8),(3,5),(3,7),(4,6),(4,8)):
            trial=frozenset(range(0,top+1,stride))|{top}
            if trial not in other:
                other.append(trial)
        rows=[]
        for trial in other:
            if trial==frozenset(levels):
                bound=proof['guarantee']
            else:
                bound=certified(shapes,trial,k)
            if bound<=budget:
                rows.append((sum(space[h] for h in trial),sorted(trial),bound))
        _,chosen,upper=min(rows)
        store=Archive(levels=chosen)
        for end,batch in zip(CALENDAR,events,strict=True):
            store.publish(end,batch)
        blob,counts=disk.save(store)
        target=out/f'k{k}-t{budget}.archive'
        target.write_bytes(blob)
        restored=disk.load(blob,raw,sha256(blob).digest())
        # Capture an actual strongest small multiproof, including the exact worst when k<=8.
        worst,t,q=exact(shapes,set(chosen),min(k,8))
        witness(restored,full,t,q,raw,None,worst)
        assert worst<=upper<=budget
        result.append(dict(capacity=k,hash_budget=budget,all_input_plan=sorted(levels),initial_proof=proof,
                           selected=chosen,certified_maximum=upper,exact_up_to_eight=worst,
                           attained_queries=len(q),attained_epoch=t,**counts))
    (out/'batch-budgets.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('test','large'))
    p.add_argument('--src',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22/batches'))
    a=p.parse_args()
    a.out.mkdir(exist_ok=True,parents=True)
    print(json.dumps(test() if a.mode=='test' else real(a.src,a.out),sort_keys=True))
