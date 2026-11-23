"""Measure native shared-join savings and verify full rank-window proofs in their matching ordered catalogs."""

from hashlib import sha256
from itertools import permutations
import json
from math import isqrt
from random import Random

from check_shared_order_frontier import OUT
from ct_cold_disclosure import TreeHash
from shared_order_frontier import Archive,restore
from shared_order_pairs import build
from shared_order_source import pair


def ceil_log(n):
    return (n-1).bit_length() if n>1 else 0


def instance(perm,rng,*,all_intervals=False):
    n=len(perm);raw=[i.to_bytes(8,"big") for i in range(n)]
    corpus=[(i,k,TreeHash.leaf(raw[i])) for i,k in enumerate(perm)]
    base=Archive(corpus,"morton")
    m=ceil_log(n);u=1<<m
    budgets=sorted({0,1,max(1,m),max(1,isqrt(n)//2)})
    report=[]
    for t in budgets:
        a,b,info=build(base,t)
        w=info["strip_width"];q=(n+w-1)//w
        bound=2*ceil_log(q)+2*(1+2*ceil_log(w)+2*t)
        cap=min(t,w//2)
        if n:
            assert info["shared_pairs"]*(cap+2*(w//2))>=info["candidate_pairs"]*cap
        stats={}
        for tag,axis,tree,other in (("x",0,a,b),("y",1,b,a)):
            all_rows=sorted(base.rows,key=lambda r:r.x if not axis else r.y)
            if all_intervals:
                intervals=[(i,j) for i in range(n) for j in range(i+1,n+1)]
            else:
                intervals=[]
                for k in sorted({1,2,min(n,m),min(n,isqrt(n)),max(1,n//3)}):
                    if k>n:continue
                    intervals.extend((start,start+k) for start in {0,n-k,*[rng.randrange(n-k+1) for _ in range(5)]})
            high=high_morton=0
            for z,(lo,hi) in enumerate(intervals):
                points={r.x for r in all_rows[lo:hi]}
                program=tree.program(points)
                count=len(program[1]);high=max(high,count)
                assert count<=bound
                if t==budgets[0]:
                    morton=base.program(points);fm=len(morton[1]);high_morton=max(high_morton,fm)
                    # At bit level j, at most two boundary coordinate strips, k hits and 2*width points.
                    k=hi-lo
                    layers=sum(min(1<<j,k,u>>j) for j in range(m+1))
                    assert fm<=8*layers
                if z%max(1,len(intervals)//9)==0:
                    merged=pair(a.root,b.root)
                    bind=(lambda h:pair(other.root,h)) if axis else (lambda h:pair(h,other.root))
                    xs,ys=restore(merged,program,root_binding=bind)
                    ranks=ys if axis else xs
                    assert sorted(ranks)==list(range(lo,hi))
            stats[tag]=dict(queries=len(intervals),max_observed=high)
            if t==budgets[0]:stats[tag]["morton_max"]=high_morton
        report.append(dict(**info,certified_analytic_bound=bound,queries=stats))
    return report


def run():
    rng=Random(884)
    # Independently check all two-rank permutations and positive intervals through size five.
    exhaustive=0
    for n in range(1,6):
        for p in permutations(range(n)):
            instance(p,rng,all_intervals=True);exhaustive+=1
    result=dict(exhaustive_permutations=exhaustive,examples={})
    for n in (1024,4096,16384):
        d=isqrt(n)
        for name in ("transpose","shuffled"):
            p=[(i%d)*d+i//d for i in range(n)]
            if name=="shuffled":rng.shuffle(p)
            result["examples"][f"{name}-{n}"]=instance(p,rng)
    OUT.mkdir(exist_ok=True,parents=True)
    (OUT/"shared-pairs.json").write_text(json.dumps(result,indent=2)+"\n")
    print(exhaustive,[(k,[(x["budget"],x["saved_against_disjoint"]) for x in v]) for k,v in result["examples"].items()])


if __name__=="__main__":
    run()
