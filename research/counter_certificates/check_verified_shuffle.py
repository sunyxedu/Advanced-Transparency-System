"""Cross-check FIFO phase bounds and the minimum retained exceptions on small and weighted permutations."""

from itertools import permutations,combinations
from random import Random
import json

from cache_reorder_lanes import allocation,budgeted,greene,select
from verified_stream_shuffle import Tails,make,validate,route_steps


def width(order):
    tails=Tails()
    for v in order:tails.insert(v)
    return len(tails.items)


def run():
    checks=0
    for n in range(7):
        src=[bytes([i]) for i in range(n)]
        for order in permutations(range(n)):
            rank={v:i for i,v in enumerate(order)}
            for b in (2,3):
                wire=make(src,list(order),b)
                assert validate(src,wire,b)==[src[i] for i in order]
                r=[rank[i] for i in range(n)]
                picked=select(r,b)
                assert width([v for i,v in enumerate(r) if i in picked])<=b
                assert len(picked)==sum(greene(r,b));checks+=1
    rng=Random(456);weighted=0
    for n in range(1,11):
        for _ in range(10):
            r=list(range(n));rng.shuffle(r);cost=[rng.randint(1,31) for v in r]
            for b in (1,2,3):
                take=select(r,b,cost)
                best=max(sum(cost[i] for i in s) for k in range(n+1) for s in combinations(range(n),k)
                         if width([r[i] for i in s])<=b)
                assert sum(cost[i] for i in take)==best;weighted+=1
    budgets=0
    for n in range(1,9):
        for _ in range(7):
            v=list(range(n));rng.shuffle(v)
            u=list(reversed(v))
            for s in range(n+1):
                remote,w=budgeted(v,s)
                expected=min(width([v[i] for i in ids]) for ids in combinations(range(n),n-s))
                assert len(remote)==n-s and w==width([v[i] for i in sorted(remote)])==expected
                shared,counts=allocation([u,v],s)
                goal=min(max(budgeted(u,x)[1],budgeted(v,s-x)[1]) for x in range(s+1))
                assert shared==goal and sum(counts)==s;budgets+=1
    # Karrenbauer et al.'s two-queue obstruction, B_4^2. Every possible first-stage shuffle still has width >=3.
    seq=[3,2,1,6,5,4,9,8,7,0];best=len(seq);seen=set()
    def merge(l,r,pre):
        if not l or not r:
            result=tuple(pre+l+r)
            if result not in seen:seen.add(result)
        else:
            merge(l[1:],r,pre+l[:1]);merge(l,r[1:],pre+r[:1])
    for mask in range(1<<(len(seq)-1)):
        first=[v for i,v in enumerate(seq) if mask>>i&1]
        second=[v for i,v in enumerate(seq) if not (mask>>i&1)]
        merge(first,second,[])
    best=min(map(width,seen))
    target=sorted(range(len(seq)),key=seq.__getitem__)
    assert best==3 and len(route_steps(target,2))==3
    return dict(exhaustive=checks,weighted=weighted,cache_budgets=budgets,hard_first_stage_options=len(seen),best_remaining_width=best)


if __name__=='__main__':print(json.dumps(run()))
