"""Exercise absolute surviving switch ranks, inactive gaps, compact boundary matrices and plan reconstruction."""

from bisect import bisect_right
from itertools import product
import json
from random import Random

from check_dynamic_interval_assignment import AREA,price
from dynamic_interval_assignment import IntervalAssignment,sweep
from dynamic_predecessor_assignment import CompactIntervalAssignment
from packed_digit_runs import require
from term_interval_portfolio import Period,optimum


def actual(q,left,right,fees,licence,tiers):
    total=price(q,left,right,fees,licence)
    if total is None:
        return None
    starts=[i for i,_ in tiers]
    sequence=[c for c in q if c is not None]
    for j in range(1,len(sequence)):
        if sequence[j-1]!=sequence[j]:
            total+=tiers[bisect_right(starts,j)-1][1]
    return total


def coverage():
    cases=0
    ranges=[(a,b) for a in range(3) for b in range(a,3)]
    for mask in range(1<<12):
        sides=[[Period(a,b,1+(a+b)%3) for j,(a,b) in enumerate(ranges) if mask>>(j+6*c)&1] for c in (0,1)]
        fees=[(0,1),(1,0),(0,0)]
        licence=(None,2,3,1)
        general=IntervalAssignment(3,*sides,fees=fees,licence=licence)
        compact=CompactIntervalAssignment(3,*sides,fees=fees,licence=licence)
        # Both insertions and deletions can change a disjoint sibling's initial predecessor.
        for i in (2,0,2,1,2,0,2,1):
            enabled=not general.active[i]
            general.set_active(i,enabled)
            compact.set_active(i,enabled)
            require(general.cost()==compact.cost(),'one toggled source interval has the wrong price')
            plan=compact.plan()
            if plan is None:
                require(compact.cost() is None,'missing feasible plan')
            else:
                require(price(plan,*sides,fees,licence)==general.cost(),'reconstruction used an incorrectly priced interval')
            cases+=1
    return cases


def switches():
    rng=Random(589)
    cases=0
    for j in range(800):
        m=rng.randrange(8)
        sides=[[Period(a,b,rng.randrange(9)) for a in range(m) for b in range(a,m) if rng.randrange(5)==0] for _ in range(2)]
        fees=[(rng.choice((None,0,1,2)),rng.choice((None,0,2,3))) for _ in range(m)]
        licence=tuple(rng.choice((0,None,1,3,1<<80)) for _ in range(4))
        tiers=[(t,rng.randrange(8)) for t in (0,2,3,5,6)]
        compact=CompactIntervalAssignment(m,*sides,fees=fees,licence=licence,switch_tiers=tiers)
        active=[True]*m
        for k in range(9):
            if m:
                i=rng.randrange(m)
                active[i]=not active[i]
                compact.set_active(i,active[i])
            if k==5:
                compact.reset(active)
            assignments=product(*[(0,1) if on else (None,) for on in active])
            want=min((v for q in assignments if (v:=actual(q,*sides,fees,licence,tiers)) is not None),default=None)
            require(want==compact.cost(),'different surviving absolute-rank switch tariff')
            q=compact.plan()
            if q is not None:
                require([c is not None for c in q]==active and actual(q,*sides,fees,licence,tiers)==want,
                        'wrong plan under original active-rank tariff')
            else:
                require(want is None,'missing required switch-price witness')
            cases+=1
    return cases


def genuine_widths():
    # An actual base-128 switch ordinal becomes one byte shorter when a predecessor leaves.
    m=277
    tiers=[(0,1),(128,2)]
    fees=[(0,None) if i%2==0 else (None,0) for i in range(m)]
    expires=[(107*i)%m for i in range(m)]
    points=[(i,3*i) for i in range(m+1)]
    result=sweep(expires,(),(),points,fees=fees,switch_tiers=tiers)
    for (h,raw),(_,p) in zip(points,result.curve,strict=True):
        sequence=[i%2 for i in range(m) if expires[i]>h]
        want=raw+sum(len(_varint(j)) for j in range(1,len(sequence)) if sequence[j]!=sequence[j-1])
        require(p==want,'encoded absolute switch ranks changed after deletion')
    for near in (0,1,7,42,127):
        # Constant switch price also follows the original static skyline API directly.
        active=[i for i in range(m) if expires[i]>near]
        static=optimum(len(active),{}, {},fees=[(0,100000) if i%2==0 else (100000,0) for i in active],switch=5)
        other=sweep(expires,(),(),[(near,0)],fees=fees,switch_tiers=[(0,5)])
        require(other.cost==static.cost,'constant switching and static interval solver differ')
    return len(points)


def simultaneous():
    rng=Random(65479)
    cases=0
    for _ in range(500):
        m=rng.randrange(2,11)
        terms=[[Period(i,j,1+(i+j)%5) for i in range(m) for j in range(i,m) if rng.randrange(4)==0] for _ in range(2)]
        fees=[(rng.choice([0,1,None]),rng.choice([0,2,None])) for i in range(m)]
        licence=(None,3,0,1)
        tiers=[(i,rng.randrange(6)) for i in (0,2,4,7,8)]
        batched=CompactIntervalAssignment(m,*terms,fees=fees,licence=licence,switch_tiers=tiers)
        act=[True]*m
        for j in range(7):
            ids=[i for i in range(m) if rng.randrange(3)==0]
            if j%2:
                for i in ids:
                    batched.set_active(i,True)
                    act[i]=True
            else:
                rng.shuffle(ids)
                batched.remove_many(ids+ids[:2])
                for i in ids:
                    act[i]=False
            choices=product(*[(0,1) if x else (None,) for x in act])
            want=min((v for q in choices if (v:=actual(q,*terms,fees,licence,tiers)) is not None),default=None)
            require(batched.cost()==want,'price changed after simultaneous cutoff deletion')
            if want is not None:
                require(actual(batched.plan(),*terms,fees,licence,tiers)==want,'incorrect reconstructed batch deletion')
            cases+=1
    return cases


def _varint(n):
    v=bytearray()
    while n>=128:
        v.append((n&127)|128)
        n>>=7
    v.append(n)
    return bytes(v)


if __name__=='__main__':
    out=dict(complete_two_sided_families=coverage(),variable_fee_switch_states=switches(),absolute_varint_cutoffs=genuine_widths(),
             simultaneous_changes=simultaneous())
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/'predecessor.json').write_text(json.dumps(out,indent=2)+'\n')
    print(out,flush=True)
