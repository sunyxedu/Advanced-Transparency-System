"""Compare interval prices with individual native proof bytes and both exact solvers."""

from itertools import product
from random import Random

from ct_balance_log import route
from dual_native_cut import flow_schedule
from ordered_view_evidence import Names, OrderedView, read_view, read_view_tree
from term_interval_portfolio import Period,optimum,price


def games():
    rng=Random(36288)
    for _ in range(230):
        n=rng.randrange(1,9)
        arms=[]
        for side in range(2):
            terms={}
            for i in range(rng.randrange(1,20)):
                a=rng.randrange(n);b=rng.randrange(a,n)
                terms[side,i]=Period(a,b,rng.randrange(24))
            arms.append(terms)
        fees=[(rng.randrange(10),rng.randrange(10)) for _ in range(n)]
        slow=min(price(sel,*arms,fees=fees) for sel in product((0,1),repeat=n))
        fast=optimum(n,*arms,fees=fees)
        cost,sel=flow_schedule(n,*arms,fees)
        assert slow==fast.cost==cost==price(sel,*arms,fees=fees)
    print('230 independently enumerated two-view games passed')


def check(case,n):
    from check_lifetime_fused_source import current
    s,_,_=current(case,n)
    rng=Random(913)
    checks=0
    for e,view in enumerate(s.views['ordinary'][1:],1):
        keys=list(sorted({k for names in s.labels[:view.size] for k in names}))
        names=sorted({*(keys[:2]),b'absent-probe',b'second-missing-key'},key=route)
        stop=view.size//2
        segments=[(k,a,b) for k in names for a,b in ((0,stop),(stop,view.size)) if a<b]
        pool=set(range(view.size))
        table=Names(names)
        d=OrderedView(s.ordinary,e,segments,pool,table)
        old=OrderedView(s.ordinary,e,segments,pool,table,prune=False)
        # Independent literal original rows. Returning an opaque positive interior is not sufficient.
        rows=dict(enumerate(s.raw[:view.size]))
        independent=[tuple((p,rows[p]) for p in range(lo,hi) if k in s.labels[p]) for k,lo,hi in segments]
        for mask in range(1<<len(segments)):
            use=[j for j in range(len(segments)) if mask>>j&1]
            packet=d.encode(use)
            assert packet==old.encode(use)
            expected=sum(w.weight for w in d.periods.values() if any(w.first<=j<=w.last for j in use))
            assert expected==len(packet)+(4 if use else 0)
            if use:
                got=read_view(view,table,rows,packet,[segments[j] for j in use])
                assert got==read_view_tree(view,table,rows,packet,[segments[j] for j in use])
                assert got==[independent[j] for j in use]
            checks+=1
    print(case,n,checks,'serialized native subsets with actual latest-state heads and absent names')


if __name__=='__main__':
    import sys
    games()
    if len(sys.argv)>1:
        check(sys.argv[1],int(sys.argv[2]))
