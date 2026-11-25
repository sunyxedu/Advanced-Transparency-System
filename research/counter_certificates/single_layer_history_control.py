"""Give the historical median-layer rule all stationary hashes and any one optimal original depth."""

import json

from distributed_history_separation import AREA
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_external_audit import verify_lookup
from vindex_lifetime_cache import Reader, native_lifetimes, write_cache


def run(j):
    folder=AREA/str(j)
    plan=NativePlan(folder/"original")
    pins,rows,spans=native_lifetimes(plan)
    stable={v for v,(a,b) in zip(rows,spans,strict=True) if a!=b}
    mid=plan.epochs//2
    root=plan.root_ids[mid]-1
    levels={}
    ordered=[]
    stack=[(root,0)]
    while stack:
        v,depth=stack.pop()
        levels[v]=depth
        ordered.append(v)
        if v<plan.branch_rows:
            stack.extend((c,depth+1) for c in plan.pairs[v])
    order=list(reversed(ordered))
    height=max(levels.values())
    results=[]
    for frozen_depth in range(height+1):
        work={}
        for v in order:
            fixed=v in stable or v in pins or levels[v]==frozen_depth
            if v>=plan.branch_rows:
                work[v]=int(not fixed),0,v
            else:
                left,right=plan.pairs[v]
                a,b=work[left],work[right]
                fresh=0 if fixed else 1+a[0]+b[0]
                w,tip=max((a[1]+b[0],a[2]),(b[1]+a[0],b[2]))
                work[v]=fresh,w,tip
        results.append(work[root][1:])
    best=min(range(height+1),key=lambda k:results[k][0])
    # Immutable versions at each permanent site have the same depth on this fixed complete topology.
    site_depth={plan.site_of[v]:h for v,h in levels.items()}
    mask=bytearray(v in stable or site_depth[plan.site_of[v]]==best for v in rows)
    write_cache(plan,folder/"best-one-level",pins,rows,mask)
    physical=Reader(folder,folder/"original","best-one-level",mapped=True)
    try:
        value,tip=results[best]
        key,_=physical._leaf(tip)
        physical.reset()
        got,proof,_=physical.lookup(mid,key)
        verify_lookup(plan.roots[mid],key,got,proof)
        require(physical.hash_calls==value,"best single-depth lower bound lacks a genuine original point witness")
    finally:
        physical.close()
    return dict(j=j,height=height,best_level=best,best_worst=results[best][0],best_words=sum(mask),
                median_floor_worst=results[height//2][0],median_ceil_worst=results[(height+1)//2][0],
                all_depth_worst=[x[0] for x in results])


if __name__=="__main__":
    results=[run(j) for j in range(2,9)]
    (AREA/"single-level.json").write_text(json.dumps(results,indent=2)+"\n")
    print([(r["j"],r["best_level"],r["best_worst"],r["median_floor_worst"]) for r in results])
