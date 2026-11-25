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
    def work_at(frozen_depth,upper_prefix):
        work={}
        for v in order:
            selected=levels[v]<=frozen_depth if upper_prefix else levels[v]==frozen_depth
            fixed=v in stable or v in pins or selected
            if v>=plan.branch_rows:
                work[v]=int(not fixed),0,v
            else:
                left,right=plan.pairs[v]
                a,b=work[left],work[right]
                fresh=0 if fixed else 1+a[0]+b[0]
                w,tip=max((a[1]+b[0],a[2]),(b[1]+a[0],b[2]))
                work[v]=fresh,w,tip
        return work[root][1:]
    results=[work_at(d,False) for d in range(height+1)]
    upper=[work_at(d,True)[0] for d in range(j+2)]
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
    require(upper[0]==(1<<j)*(j+2)-1 and upper[-1]==j and all(a>=b for a,b in zip(upper,upper[1:])),
            "all upper-cache budgets disagreed on the extreme original point counts")
    return dict(j=j,height=height,best_level=best,best_worst=results[best][0],best_words=sum(mask),
                median_floor_worst=results[height//2][0],median_ceil_worst=results[(height+1)//2][0],
                all_depth_worst=[x[0] for x in results],all_upper_worst=upper,
                upper_date_specific_words=[plan.epochs*((1<<d)-1) for d in range(j+2)])


if __name__=="__main__":
    results=[run(j) for j in range(2,9)]
    (AREA/"single-level.json").write_text(json.dumps(results,indent=2)+"\n")
    print([(r["j"],r["best_level"],r["best_worst"],r["median_floor_worst"]) for r in results])
