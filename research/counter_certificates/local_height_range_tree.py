"""A constant-weight range layout with logarithmic height in every individual subtree."""

from functools import lru_cache
from math import comb
from pascal_range_index import Layout,Node,fork
from snapshot_hash_archive import occurrence


@lru_cache(None)
def available(left,right,cutoff=24):
    t=left+right
    if t<=cutoff:
        return comb(t,left)
    if 4*min(left,right)<t:
        return 0
    return available(left-1,right,cutoff)+available(left,right-1,cutoff)


def geometry(n,leaf,join,cutoff=24):
    if n<1 or cutoff<4:
        raise ValueError("nonempty local layout and cutoff of at least four required")
    h=0
    while available(h//2,h-h//2,cutoff)<n:
        h+=1
    a,b=h//2,h-h//2
    total=available(a,b,cutoff)
    def prefix(x):
        return x*n//total
    def tree(start,left,right):
        count=available(left,right,cutoff)
        lo,hi=prefix(start),prefix(start+count)
        if hi==lo:
            return None
        if hi==lo+1:
            return leaf(lo)
        take=available(left-1,right,cutoff) if left else 0
        lhs=tree(start,left-1,right) if take else None
        rhs=tree(start+take,left,right-1) if count>take else None
        if lhs is None:
            return rhs
        return lhs if rhs is None else join(lhs,rhs)
    return tree(0,a,b),h,total


def build(rows,cutoff=24):
    result=Layout([])
    result.rows=sorted(rows)
    result.keys=[(k,p) for k,p,_ in result.rows]
    if any(a>=b for a,b in zip(result.keys,result.keys[1:])):
        raise ValueError('duplicate source occurrence')
    result.count=len(rows)
    if not result.count:
        return result,0,1
    def leaf(i):
        return Node(i,i+1,occurrence(*result.rows[i]))
    result.root,h,total=geometry(result.count,leaf,fork,cutoff)
    result.digest=result.root.digest
    return result,h,total
