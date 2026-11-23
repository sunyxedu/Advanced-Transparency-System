"""Enumerate commuting native four-cell publications against warm clairvoyance and verify geometric lower witnesses."""

from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

from commute_square_oracle import MatchingSelector, ThresholdSelector, all_cache_cost, bounds, tariff


OUT=Path("tmp/quadrant-commute-2026-11-23")


def shape(order,values,cache):
    """A direct, independent native tree builder. Empty children are promoted, keys carry fresh values."""
    def fork(axis,a,b):
        if not a or not b:
            return a or b
        data=b"QTfork01"+bytes([axis])+a+b
        cache.add(data)
        return sha256(data).digest()
    top=[]
    for side in (0,1):
        keys=sorted((k for k in range(4) if k>>(1-order)&1==side),key=lambda k:k>>order&1)
        top.append(fork(1-order,values[keys[0]],values[keys[1]]))
    return fork(order,*top)


def actual(requests,orders,occupied):
    vals=[(sha256(bytes([i,0])).digest() if occupied>>i&1 else None) for i in range(4)]
    saved=set()
    shape(orders[0],vals,saved)
    initial=len(saved)
    for e,(u,s) in enumerate(zip(requests,orders[1:],strict=True),1):
        for i in range(4):
            if u>>i&1:
                vals[i]=sha256(b"fresh"+bytes([i])+e.to_bytes(4,"big")).digest()
        shape(s,vals,saved)
    return len(saved)-initial


def check_native():
    rng=Random(3182)
    for _ in range(100):
        p=rng.randrange(16)
        req=[rng.randrange(16) for _ in range(5)]
        true=min(actual(req,orders,p) for orders in product(range(2),repeat=len(req)+1))
        assert true==all_cache_cost(p,req)
    return 100


def limits(occupied,req):
    ans=bounds(occupied,req)
    opt=all_cache_cost(occupied,req)
    assert ans["base"]+ans["matching"]==opt==all_cache_cost(occupied,req,warm=False)
    online=ans["base"]+ans["deterministic_extra"]
    randomized=2*ans["base"]+ans["twice_random_extra"]
    leaves=ans["changed_quadrants"]
    # One unit allows an externally held starting orientation vs freely picked offline initial state.
    b=2 if occupied==15 else 1
    assert (2*b+1)*(online-1)<=(2*b+2)*opt
    assert (2*b+1)*(randomized-2)<=(4*b+3)*opt
    if occupied.bit_count()>=3:
        b=4 if occupied==15 else 2
        assert (2*b+1)*(online+leaves-1)<=(2*b+2)*(opt+leaves)
        assert (2*b+1)*(randomized+2*leaves-2)<=(4*b+3)*(opt+leaves)


def heavy_lower(occupied,rounds):
    h,pa,pb=(9,3,5) if occupied==15 else (1,4,2)
    req=[]
    order=0
    for _ in range(rounds):
        pref=pb if order==0 else pa
        req.extend((h,pref)); order=1-order
    r=bounds(occupied,req)
    opt=all_cache_cost(occupied,req,initial=0)
    assert opt==r["base"]
    online=r["base"]+r["deterministic_extra"]
    assert online==opt+rounds
    # Independent uniform f and a fixed history give a half chance of a wrong published order.
    assert r["twice_random_extra"]==rounds
    return dict(occupied=occupied,phases=rounds,offline=opt,follow=online,
                randomized_twice=2*opt+r["twice_random_extra"],leaf_sha=r["changed_quadrants"])


def check_selectors():
    rng=Random(9332)
    checked=0
    for initial in (0,7,15):
        for _ in range(80):
            trace=[rng.randrange(16) for _ in range(8)]
            row, col, prefs=0,0,0
            budgets=[1,3]
            exp_matching=0
            for coins in product(range(2),repeat=len(trace)+1):
                bits=iter(coins)
                ctrl=MatchingSelector(next(bits))
                occupied=initial
                for u in trace:
                    old=ctrl.order
                    _,_,_,matrix,_,_=tariff(occupied,u)
                    new=ctrl.choose(occupied,u,lambda:next(bits))
                    exp_matching+=matrix[2*old+new]
                    occupied|=u
            report=bounds(initial,trace)
            assert exp_matching==(2*report["base"]+report["twice_random_extra"])*(1<<len(trace))
            occupied=initial
            for u in trace:
                occupied,_,_,matrix,_,kind=tariff(occupied,u)
                row+=matrix[0];col+=matrix[3];prefs+=kind in (0,1)
            for r in budgets:
                expense=changes=0
                for theta in range(-r,r+1):
                    algo=ThresholdSelector(theta)
                    occupied=initial
                    for u in trace:
                        old=algo.order
                        _,_,_,matrix,_,_=tariff(occupied,u)
                        new=algo.choose(occupied,u)
                        expense+=matrix[2*old+new]
                        changes+=old!=new
                        occupied|=u
                assert changes<=prefs and expense<=(2*r+1)*(min(row,col)+r)+prefs
            checked+=1
    return checked


def main():
    total=0
    # All 3-event words from every starting occupancy, all 4-event words at the two meaningful plateaus.
    for p in range(16):
        for req in product(range(16),repeat=3):
            limits(p,req);total+=1
    for p in (7,15):
        for req in product(range(16),repeat=4):
            limits(p,req);total+=1
    rng=Random(734)
    for _ in range(5000):
        req=[]
        p=rng.randrange(16)
        seen=p
        # Long occupancy plateaus and crossed 3-to-4 phase changes, plus true empty releases.
        for _ in range(rng.randrange(5,37)):
            u=rng.randrange(16)
            if rng.randrange(10):
                u&=seen
            req.append(u);seen|=u
        limits(p,req);total+=1
    result=dict(actual_hash_oracles=check_native(),checked_traces=total,random_selector_checks=check_selectors(),
                tight_phases=[heavy_lower(p,20) for p in (7,15)])
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/"finite.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))


if __name__=="__main__":
    main()
