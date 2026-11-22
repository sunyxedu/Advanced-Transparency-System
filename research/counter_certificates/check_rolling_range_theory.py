"""Exhaustive capacity and wire/CPU tariffs for a rank proof reusing already derived rolling-state leaves."""

from functools import lru_cache
from math import comb


@lru_cache(maxsize=None)
def shapes(n):
    if n==1:return (None,)
    return tuple((l,r) for m in range(1,n) for l in shapes(m) for r in shapes(n-m))


def shape_cost(shape):
    paths=[]
    def go(node,a,steps,brother):
        if not node:
            paths.append((len(steps),tuple(steps),brother));return a+1
        # First compute leaf counts for the left side once at this node.
        m=count(node[0])
        mid=go(node[0],a,steps+[(False,0,0)],False)
        assert mid==a+m
        return go(node[1],mid,steps+[(True,a,m)],m==1)
    n=go(shape,0,[],False)
    worst=summed=extra=0
    direct_sum=0
    for j,(h,path,brother) in enumerate(paths):
        local=[]
        for i in range(j+1):
            known=[w for left,x,w in path if left and x>=max(0,i-1)]
            v=h+int(i>0)-len(known)
            summed+=v;extra+=sum(w-1 for w in known);local.append(v)
        assert max(local)==h+int(j>0)-int(j>0 and brother)
        worst=max(worst,max(local))
        direct_sum+=(j+1)*h+j-sum(x+2 for left,x,w in path if left)
    assert direct_sum==summed
    return n,worst,summed,extra


@lru_cache(maxsize=None)
def count(tree):return 1 if tree is None else count(tree[0])+count(tree[1])


def balanced(h):
    t=None
    for _ in range(h):t=(t,t)
    return t


def main():
    families=0
    for n in range(1,11):
        expected=0 if n==1 else 1+(n-2).bit_length()
        vs=[shape_cost(t)[1] for t in shapes(n)]
        assert min(vs)==expected,(n,min(vs),expected)
        families+=len(vs)
    for h in range(1,9):
        n,w,s,j=shape_cost(balanced(h))
        assert n==2**h
        assert s==h*n*n//4-h*n//2+n*(n-1)
        assert j==(n*n//4+n)*(n-1-h)-(n//2)*((n*n-1)//3-n+1)
    print(families,'ordered trees and all rank intervals verified')


if __name__=='__main__':main()
