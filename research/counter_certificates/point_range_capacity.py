"""Exact sorted Merkle frontier when positive point depth and contiguous-range siblings are both capped."""

from functools import lru_cache
from math import comb


@lru_cache(None)
def capacity(height,extra,left,right):
    """Remaining interval budget equals remaining point height plus the invariant slack extra."""
    if min(height,extra,left,right)<0 or max(left,right)>height:
        raise ValueError('invalid point, interval or direction bound')
    if min(height,left,right)==0:
        return 1
    cap=height+extra
    def value(j):
        return capacity(height-1,extra,left-1,min(j,right,height-1))+capacity(
            height-1,extra,min(cap-j,left,height-1),right-1)
    return max(value(j) for j in range(min(cap,height)+1))


def max_count(height,extra):
    return capacity(height,extra,height,height)


@lru_cache(None)
def split(height,extra,left,right,n):
    cap=height+extra
    choices=[]
    for j in range(min(cap,height)+1):
        a=(height-1,extra,left-1,min(j,right,height-1))
        b=(height-1,extra,min(cap-j,left,height-1),right-1)
        na,nb=capacity(*a),capacity(*b)
        if na+nb>=n:
            m=min(na,n-1,max(1,n//2,n-nb))
            choices.append((abs(n-2*m),abs(cap-2*j),m,a,b))
    if not choices:
        raise ValueError('infeasible point/range frontier')
    return min(choices)[2:]


def drawdown_capacity(height,extra):
    """Exact subsequence on the explicit lexicographic bit words, independent of any binary tree recursion."""
    best=[-1]*(height+1)
    for i in range(1<<height):
        weight=i.bit_count()
        next_row=best.copy()
        # Start at this word or extend an eligible subsequence, keeping its running maximum.
        next_row[weight]=max(next_row[weight],1)
        for maximum,score in enumerate(best):
            if score>=0 and maximum<=weight+extra:
                m=max(weight,maximum)
                next_row[m]=max(next_row[m],score+1)
        best=next_row
    return max(best)


def central_slab(height,extra):
    width=min(height+1,extra+1)
    low=(height-width+1)//2
    return sum(comb(height,k) for k in range(low,low+width))


def best_budgets(n):
    from pascal_range_index import exact_height
    if n<1:
        raise ValueError('positive leaf count required')
    out=[]
    unconstrained=exact_height(n)
    for h in range((n-1).bit_length(),unconstrained+1):
        low,high=0,h
        while low<high:
            d=(low+high)//2
            if max_count(h,d)>=n:
                high=d
            else:
                low=d+1
        if not out or h+low<out[-1][1]:
            out.append((h,h+low))
    return out


def turns(n,h,extra):
    """A concrete attaining ordered tree; return the true left/right turns for every rank."""
    if max_count(h,extra)<n or n<1:
        raise ValueError('insufficient real point/range budget')
    rows=[]
    def build(size,limits,left,right):
        if size==1:
            rows.append((left,right))
        else:
            m,a,b=split(*limits,size)
            build(m,a,left+1,right);build(size-m,b,left,right+1)
    build(n,(h,extra,h,h),0,0)
    return rows
