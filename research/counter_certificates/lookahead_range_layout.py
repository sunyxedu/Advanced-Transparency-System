"""Compare feasible boundary allocations using actual endpoint weights and exact small subtrees."""

from bisect import bisect_left
from functools import lru_cache
from itertools import accumulate
import numpy as np

from point_range_capacity import best_budgets,capacity,split
from range_endpoint_weights import WorkNode,constrained_optimum,layout,rotate,weighted_cost


def fit(rows,first,last,*,small=16):
    h,t=best_budgets(len(rows))[0]
    a=np.asarray(first,dtype=np.int64)
    b=np.asarray(last,dtype=np.int64)
    if sum(first)*(h+t)>=1<<62:
        raise ValueError('endpoint price exceeds this compiled dot-product range')
    both=list(accumulate((p+q for p,q in zip(first,last,strict=True)),initial=0))
    @lru_cache(maxsize=65536)
    def reference(n,bounds):
        if n==1:
            v=np.zeros(1,dtype=np.int64)
            return v,v
        m,low,high=split(*bounds,n)
        l,r=reference(m,low);s,t=reference(n-m,high)
        return np.concatenate((l+1,s)),np.concatenate((r,t+1))
    tests=states=0
    def offset(v,delta):
        todo=[v]
        while todo:
            cur=todo.pop()
            cur.lo+=delta;cur.hi+=delta
            if cur.left is not None:
                todo.extend((cur.left,cur.right))
        return v
    def child(i,j,bounds):
        nonlocal tests,states
        n=j-i
        if n==1:
            return WorkNode(i,j)
        height,extra,left,right=bounds
        if n<=small:
            tree,_,size=constrained_optimum(first[i:j],last[i:j],height,height+extra,directions=(left,right))
            states+=size
            return offset(tree,i)
        baseline=split(*bounds,n)
        options={baseline}
        cap=height+extra
        median=bisect_left(both,(both[i]+both[j]+1)//2,i,j+1)-i
        for u in range(min(height,cap)+1):
            low=(height-1,extra,left-1,min(right,u,height-1))
            high=(height-1,extra,min(left,cap-u,height-1),right-1)
            lo=max(1,n-capacity(*high));hi=min(n-1,capacity(*low))
            if lo>hi:
                continue
            for m in [lo,hi,(lo+hi)//2,(3*lo+hi)//4,(lo+3*hi)//4,n//2,median]:
                options.add((min(hi,max(lo,m)),low,high))
        best=None
        for m,low,high in sorted(options):
            p=i+m
            ll,lr=reference(m,low);rl,rr=reference(n-m,high)
            cost=int(a[i:p]@lr+b[i:p]@ll+a[p:j]@rr+b[p:j]@rl+a[p:j].sum()+b[i:p].sum())
            candidate=cost,abs(n-2*m),int((m,low,high)!=baseline),m,low,high
            if best is None or candidate<best:
                best=candidate
            tests+=1
        _,_,_,m,low,high=best
        return WorkNode(i,j,child(i,i+m,low),child(i+m,j,high))
    root=child(0,len(rows),(h,t-h,h,h))
    reference.cache_clear()
    initial=weighted_cost(layout(rows,root),first,last)
    steps,gain=rotate(root,first,last,h,t,32)
    output=layout(rows,root)
    total=weighted_cost(output,first,last)
    assert total==initial-gain and root.summary.height<=h and root.summary.hidden<=t
    return output,dict(point=h,range_limit=t,weighted_before_rotations=initial,total=total,rotations=steps,
                       feasible_alternatives=tests,small_exact_states=states,mean=total/sum(first))


if __name__=='__main__':
    import argparse,json
    from pathlib import Path
    from check_pascal_range_index import dataset
    from check_snapshot_hash_archive import source_frames
    from range_endpoint_weights import all_keyed
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('--end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/pascal-ranges-2026-11-22'))
    a=p.parse_args()
    raw,names,calendar=dataset(a.case,a.end)
    rows=sorted(item for fr in source_frames(raw,names,calendar) for item in fr)
    weights=all_keyed([(k,p) for k,p,_ in rows])
    chosen,report=fit(rows,*weights)
    report.update(root=chosen.digest.hex(),values=len(rows),complete_windows=sum(weights[0]),raw_size=calendar[-1])
    (a.out/(a.case+str(calendar[-1])+'-lookahead.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))
