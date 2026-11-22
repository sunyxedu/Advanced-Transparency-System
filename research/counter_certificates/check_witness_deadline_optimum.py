"""Compare the streaming optimum to exact set cover over every legal standard subtree, signature time and demand."""

from functools import lru_cache
from itertools import product
from random import Random
import json

from witness_subtree_deadlines import OnlinePublisher,consistency_size,eligible_start,path_size,plan,valid


@lru_cache(maxsize=None)
def depths(n):
    if n==1:return (0,)
    k=2**((n-1).bit_length()-1)
    return tuple(1+d for d in depths(k)+depths(n-k))


def brute(heads,demands,h,free):
    leafs=sorted(demands);candidates=set();covered=0
    for time in sorted(set(demands.values())|{t for t,_ in heads}):
        possible=[n for t,n in heads if t<=time]
        if not possible:continue
        n=possible[-1]
        for end in range(1,n+1):
            for a in range(end):
                least=2**((end-a-1).bit_length())
                if a%least:continue
                path=depths(end-a)
                mask=sum(1<<j for j,i in enumerate(leafs) if a<=i<end and time<=demands[i] and path[i-a]<=h)
                candidates.add(mask)
                if not a and any(size==end and at<=time for at,size in heads) and end in free:
                    covered|=mask
    want=(1<<len(leafs))-1
    reachable={covered};cost=0
    while want not in reachable:
        found={x|y for x in reachable for y in candidates}
        assert found!=reachable,'impossible deadline'
        reachable=found;cost+=1
    return cost


def check(heads,demands,h,free):
    result=plan(heads,demands,h,free_heads=free);online=OnlinePublisher(h)
    prior=0
    for time,n in heads:
        online.observe(time,n,{i:d for i,d in demands.items() if prior<=i<n},free=n in free);prior=n
    online.tick(max([online.time,*demands.values()]))
    assert online.seals==result.seals and len(result.seals)==brute(heads,demands,h,free)
    arrivals={i:next(t for t,n in heads if i<n) for i in demands}
    for i,d in demands.items():
        if i in result.free:continue
        ok=[v for v in result.seals if arrivals[i]<=v.time<=d and v.start<=i<v.end and depths(v.end-v.start)[i-v.start]<=h]
        assert ok
        latest=result.retained()[ok[0].start];assert latest.start<=i<latest.end and depths(latest.end-latest.start)[i-latest.start]<=h
    dual={}
    for seal in result.seals:
        i=seal.critical
        assert i not in result.free and seal.time==demands[i] and dual.get(seal.start,-1)<arrivals[i]
        assert seal.reference==max(n for t,n in heads if t<=seal.time) and consistency_size(seal.start,seal.end,seal.reference)<=63
        dual[seal.start]=seal.time


def run():
    cases=0;rng=Random(20261122);path_checks=0
    for n in range(1,131):
        for h in range(n.bit_length()+1):
            cutoff=eligible_start(n,h)
            assert [i for i,d in enumerate(depths(n)) if d<=h]==list(range(cutoff,n))
        for start in range(n):
            if valid(start,n):
                for i,expected in enumerate(depths(n-start),start):
                    assert path_size(start,n,i)==expected;path_checks+=1
    for n in range(1,6):
        for ends in (list(range(1,n+1)),sorted({(n+1)//2,n}),[n]):
            heads=[(2*j+1,e) for j,e in enumerate(ends)]
            ready=[next(t for t,e in heads if i<e) for i in range(n)]
            for extra in product((0,1,4),repeat=n):
                d=dict(enumerate(a+b for a,b in zip(ready,extra)))
                for h in range(min(3,n.bit_length())+1):
                    for free in (set(),set(ends),{ends[-1]}):check(heads,d,h,free);cases+=1
    for _ in range(450):
        n=rng.randint(2,10);ends=[i for i in range(1,n+1) if i==n or rng.randrange(3)==0]
        heads=[(3*j+1,e) for j,e in enumerate(ends)]
        d={i:next(t for t,e in heads if i<e)+rng.randrange(9) for i in range(n) if rng.randrange(5)}
        check(heads,d,rng.randrange(5),{e for e in ends if rng.randrange(2)});cases+=1
    return dict(exhaustive_and_randomized_schedules=cases,all_native_path_lengths=path_checks,checks='exact native set cover and disjoint interval lower certificates')


if __name__=='__main__':print(json.dumps(run(),sort_keys=True))
