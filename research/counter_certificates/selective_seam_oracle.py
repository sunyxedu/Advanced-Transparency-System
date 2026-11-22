"""Enumerate all selectable precomputed forward seam libraries and raw target subsets on a small original line."""

from itertools import combinations
from math import inf

from packed_digit_runs import require
from selective_seam_frontier import even_checkpoint_bound,unit_plan


def reachable_costs(n,edges):
    """All requesting-subset costs for arbitrary crossing intervals, with one charge per reachable incoming edge."""
    require(type(n) is int and 1<=n<=16,'bounded exact forward-set oracle')
    incoming=[0]+[1<<(i-1) for i in range(1,n+1)]
    for a,b in edges:
        require(0<=a<b<=n,'non-forward certified seam')
        incoming[b]|=1<<a
    length=1<<(n+1)
    table=[inf]*length
    for mask in range(1,length,2):
        if all(not mask>>i&1 or (mask&incoming[i]) for i in range(1,n+1)):
            table[mask]=mask.bit_count()-1
    # Any superset of the raw edges' endpoints may be reached as intermediate authenticated states.
    for i in range(1,n+1):
        bit=1<<i
        for mask in range(1,length,2):
            if not mask&bit and table[mask|bit]<table[mask]:
                table[mask]=table[mask|bit]
    return [table[1|target|target<<1] for target in range(1<<n)]


def frontier(n,max_receipts=3):
    potential=[(a,b) for a in range(n) for b in range(a+2,n)]
    cases=0
    qs=(1,2,3)
    out={}
    targets={q:[i for i in range(1<<n) if i.bit_count()==q] for q in qs}
    caps=(0,3,6,9,12,18)
    for count in range(max_receipts+1):
        for edges in combinations(potential,count):
            work=sum(b-a for a,b in edges)
            prices=reachable_costs(n,edges)
            cases+=1
            for q in qs:
                worst=max(prices[i] for i in targets[q])
                assert worst>=even_checkpoint_bound(n,count,q)
                for s in range(count,max_receipts+1):
                    for cap in caps:
                        if work<=cap:
                            key=s,cap,q
                            candidate=worst,work,edges
                            if key not in out or candidate<out[key]:
                                out[key]=candidate
    return dict(libraries=cases,points=[dict(receipts=s,build_cap=w,max_queries=q,worst=v,
                actual_build=work,library=edges) for (s,w,q),(v,work,edges) in sorted(out.items())])


def branch_separation(h):
    n=1<<h
    targets={0,n//2}
    _,jumps=unit_plan([(0,1),(n//2,n//2+1)])
    def tiling(a,b):
        if b<=1 or a>=n//2:
            return 0
        if a>=1 and b<=n//2:
            return 1
        m=(a+b)//2
        return tiling(a,m)+tiling(m,b)
    serial=len(targets)+tiling(0,n)
    assert len(jumps)+len(targets)==3 and serial==h+1
    return dict(n=n,raw=sorted(targets),branch=3,serial=serial)


if __name__=='__main__':
    import json
    report=frontier(7)
    report['two_arbitrary_raw_sites']=[branch_separation(h) for h in (3,5,10,20)]
    print(json.dumps(report,sort_keys=True))
