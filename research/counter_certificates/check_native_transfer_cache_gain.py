"""Contrast exact together-but-separately-transferable proof work with genuine canonical multiproof work."""

from fractions import Fraction
from itertools import combinations,product
from native_point_cache_gain import Jobs
from native_transfer_cache_gain import TransferJobs,width_independent


def frontier(tree,node,x):
    if not tree[node]:return [] if node==x else None
    left,right=tree[node]
    a=frontier(tree,left,x)
    if a is not None:return [right,*a]
    b=frontier(tree,right,x)
    return [left,*b] if b is not None else None


def work(tree,targets,held,weights):
    done=set()
    def visit(v):
        if v in done or v in held:return
        done.add(v)
        for c in tree[v]:visit(c)
    for v in targets:visit(v)
    return sum(weights[v] for v in done)


def main():
    ch=[(),(),(),(),(0,1),(2,3),(4,5),(),(7,1),(8,5),(),(1,2),(7,11),(12,10)]
    roots=[6,9,13];weights=[2+(i%3) for i in range(len(ch))]
    n=different=0
    for width in (1,2,3):
        for distinct in (False,True):
            job=TransferJobs(ch,roots,width,distinct=distinct,exact=True,weights=weights)
            compact=Jobs(ch,roots,width,distinct=distinct,exact=True,weights=weights)
            samples=[]
            for r in roots:
                sets=[path for leaf in range(len(ch)) if not ch[leaf] and (path:=frontier(ch,r,leaf)) is not None]
                draws=list(combinations(sets,width) if distinct else product(sets,repeat=width))
                samples.extend((set().union(*qs),Fraction(1,len(draws))) for qs in draws)
            for number in range(3):
                for selected in combinations(range(len(ch)),number):
                    kept=set(selected);want=sum(f*work(ch,qs,kept,weights) for qs,f in samples)
                    assert job.cost(kept)==want
                    gains=job.gains(kept)
                    assert width_independent(ch,roots,kept,width,distinct=distinct,weights=weights)==(want,gains)
                    assert all(want-job.cost(kept|{u})==gains[u] for u in range(len(ch)) if u not in kept)
                    if width==1:assert compact.cost(kept)==want
                    else:different+=int(compact.cost(kept)!=want)
                    n+=1
            job.greedy(6,check=True)
    varying=[1,3,2]
    for distinct in (True,False):
        subtasks=[TransferJobs(ch,[r],k,distinct=distinct,weights=weights,exact=True) for r,k in zip(roots,varying,strict=True)]
        for kept in (set(),{1,3,7}):
            cost,gains=width_independent(ch,roots,kept,varying,distinct=distinct,weights=weights)
            assert cost==sum(v.cost(kept) for v in subtasks)
            assert gains==[sum(x) for x in zip(*(v.gains(kept) for v in subtasks),strict=True)]
    assert different
    print(n,"all-target multiset/subset and cache calculations,",different,"strict native-format work differences")


if __name__=='__main__':main()
