"""Exhaust small near-half window certificates and count independent two-cluster obligations."""

from itertools import combinations,permutations
from math import ceil
from random import Random
from time import perf_counter
import json
from pathlib import Path

import relay_bucket_plan as nets


def threshold(w,p):
    t=1+(w-1)//(4*p)
    refresh=1+(t-1)//p
    return 2*(4*(t-1)+(w*t+t-refresh)//(t-refresh+1))-1


def verify(rank,w,p,samples,rng):
    boxes=nets.boxes(rank,w,precision=p)
    n=len(rank)
    points=lambda a,b,c,d:sum(1<<i for i in range(a,b+1) if c<=rank[i]<=d)
    assert all(points(*b).bit_count()>=w for b in boxes)
    if samples is None:
        intervals=combinations(range(n+1),2)
        requests=((a,b-1,c,d-1) for a,b in intervals for c,d in combinations(range(n+1),2))
    else:
        def random_box():
            a,b=sorted(rng.sample(range(n+1),2));c,d=sorted(rng.sample(range(n+1),2))
            return a,b-1,c,d-1
        requests=[(0,n-1,0,n-1),*(random_box() for _ in range(samples))]
    tested=0
    for a,b,c,d in requests:
        if points(a,b,c,d).bit_count()<threshold(w,p):continue
        assert any(a<=l<=r<=b and c<=s<=t<=d for l,r,s,t in boxes),(n,w,p,(a,b,c,d))
        tested+=1
    return tested


def lower(m,h):
    groups=[tuple(range(j*h,(j+1)*h)) for j in range(2*m)]
    rank=[r for block in [*reversed(groups[:m]),*reversed(groups[m:])] for r in block]
    obligations=[]
    for i in range(m):
        for j in range(m,2*m):
            a,b=groups[i][0],groups[j][-1]
            lo,hi=rank[a],rank[b]
            ids={x for x in range(a,b+1) if lo<=rank[x]<=hi}
            assert ids==set((*groups[i],*groups[j]))
            obligations.append(ids)
    assert all(len(u&v)<=h for u,v in combinations(obligations,2))
    return len(obligations)


def main():
    rng=Random(425);small=large=0
    for n in range(1,8):
        for rank in permutations(range(n)):
            if n==7 and rng.randrange(15):continue
            for w in range(1,(n+1)//2+1):
                small+=verify(rank,w,2,None,rng)
    for n,w,p in [(257,17,2),(512,28,2),(192,17,3),(384,24,4),(1024,70,3),(2048,145,4)]:
        for rank in [list(range(n)),list(reversed(range(n))),rng.sample(range(n),n)]:
            large+=verify(rank,w,p,600,rng)
    from ct_balance_log import route
    import external_prefix_caps as caps
    labels=caps.decode(Path('tmp/go-scaled-direct-2026-11-22/native-labels.cbor').read_bytes())
    v=[(route(k),k,p) for p,ks in enumerate(labels) for k in sorted(set(ks))]
    ranks=[0]*len(v)
    for j,p in enumerate(sorted(range(len(v)),key=lambda i:v[i])):ranks[p]=j
    actual={}
    for w in (8,32,64,256):
        t=perf_counter();_,_,_,z=nets.chain(ranks,w,precision=2)
        actual[w]=dict(**z,guaranteed_at=threshold(w,2),seconds=perf_counter()-t)
    report=dict(small_heavy_ranges=small,larger_heavy_ranges=large,cluster_obligations=lower(19,7),go=actual)
    Path('tmp/interleaved-native-2026-11-23/near-half.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report)


if __name__=='__main__':main()
