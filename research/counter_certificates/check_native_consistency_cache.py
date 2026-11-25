"""Exhaust legal earlier-size choices, genuine consistency operands and exact mixed-service price optima."""

from fractions import Fraction
from itertools import combinations
from types import SimpleNamespace
from check_native_complete_block_cache import chronology
from native_block_price import priced
from native_complete_block_cache import optimum
from native_consistency_cache import mixed_points
from rfc_catalog_query import consistency_path,inclusion_path


def run():
    tested=prices=0
    for n in range(2,12):
        for dates in ([n],list(range(1,n+1)),sorted({n,*range(1,n,3)})):
            ch,roots,coords=chronology(dates)
            ids={x:i for i,x in enumerate(coords)};ww=[i%3+1 for i in range(len(ch))]
            flags=[i%4+1 for i in range(len(dates)+1)]
            jobs,Z=mixed_points(ch,roots,[x[0] for x in coords],dates,ww,prior_weights=flags)
            exact=[0]*len(ch)
            for e,end in enumerate(dates):
                cut=SimpleNamespace(n=end,subroot=lambda a,w:ids[a,w])
                for p in range(end):
                    for v in inclusion_path(cut,p):exact[v]+=jobs.denominator//end
                for i,p in enumerate([0,*dates[:e]]):
                    for v in consistency_path(cut,p):exact[v]+=flags[i]*(jobs.denominator//Z[e])
            assert exact==jobs.base
            for k in range(min(len(ch),4)+1):
                for kept in combinations(range(len(ch)),k):
                    free=set(kept);work=[]
                    for u,kids in enumerate(ch):work.append(0 if u in free else ww[u]+sum(work[v] for v in kids))
                    assert jobs.cost(free)==sum(v*f for v,f in zip(work,exact,strict=True));tested+=1
                for charge in (3,11):
                    v,s,_=priced(jobs,charge)
                    assert optimum(jobs,len(s))[0]==v;prices+=1
    print(tested,"earlier-size or true inclusion cache checks,",prices,"jointly optimal priced schedules")


if __name__=='__main__':run()
