"""Exercise the joint one-hash guarantee and a genuine three-date non-integral raw/map example."""

from collections import Counter
from fractions import Fraction
from itertools import combinations
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from lifetime_cache_frontier import minimum_cache
from mixed_recovery_rounding import incidence_groups, split_rounding
from raw_rfc_lifetimes import RawPlan
from vindex_dated_plan import NativePlan
from vindex_external_audit import ExternalAudit, U64, mpt_leaf
from vindex_lifetime_cache import native_lifetimes


def genuine_triangle():
    records=[b"same raw entry"]*11
    dates=[7,8,11]
    raw=RawPlan(records,dates)
    odd=next((i,rs) for i,_,a,_,rs in raw.native_terms() if i not in raw.pin_ids and a is None)
    assert odd[1]==((0,0),(2,2))
    labels={0:b"A",1:b"Z",7:b"B",8:b"A"}
    with TemporaryDirectory() as d:
        src=Path(d)
        tree=ExternalAudit(src)
        try:
            # A fixed stateful source program emits by ordinal, even for identical literal bytes.
            events=sorted((labels[p],next(k for k,n in enumerate(dates,1) if p<n),p)
                          for p,data in enumerate(records) if data==b"same raw entry" and p in labels)
            tree.build(events,len(dates))
        finally:
            tree.close()
        plan=NativePlan(src)
        _,rows,periods=native_lifetimes(plan)
        spans={plan.hashes[i]:p for i,p in zip(rows,periods,strict=True)}
        a=spans[mpt_leaf(b"A",TreeHash.leaf(U64.pack(0)))]
        b=spans[mpt_leaf(b"B",TreeHash.leaf(U64.pack(7)))]
        assert (a,b)==((0,1),(1,2))
    caps,fraction,prices=split_rounding(incidence_groups([a,b]),{5:1},[1]*3)
    assert fraction==Fraction(3,2) and list(prices)==[Fraction(1,2)]*3
    return caps


def run():
    genuine_triangle()
    rng=Random(3191)
    total=0
    for e in range(2,8):
        for _ in range(50):
            perm=list(range(e))
            rng.shuffle(perm)
            terms=[]
            costs=[rng.randrange(5) for _ in range(e)]
            groups=[]
            spaces=[]
            for order in (list(range(e)),perm):
                slots=[]
                loc={}
                for _ in range(rng.randrange(1,6)):
                    a=rng.randrange(e)
                    b=rng.randrange(a,e)
                    mask=sum(1<<t for t in order[a:b+1])
                    terms.append(mask)
                    slots.append((a,b))
                    loc[mask]=loc.get(mask,0)+1
                spaces.append(slots)
                groups.append(Counter(loc))
            caps,lower,_=split_rounding(*groups,costs)
            kept=[]
            for order,intervals,cap in zip((list(range(e)),perm),spaces,caps,strict=True):
                kept.extend(minimum_cache(intervals,[cap[t] for t in order]))
            assert sum(kept)<=lower
            actual=[sum(not flag and (s>>t)&1 for flag,s in zip(kept,terms)) for t in range(e)]
            assert all(a<=b+1 for a,b in zip(actual,costs))
            exact=None
            for k in range(len(terms)+1):
                if any(all(sum(j not in indices and (mask>>t)&1 for j,mask in enumerate(terms))<=costs[t]
                           for t in range(e)) for indices in combinations(range(len(terms)),k)):
                    exact=k
                    break
            assert lower<=exact
            total+=1
    print(total,"two-family fractional bounds and integer roundings; exact original three-date triangle")


if __name__=="__main__":
    run()
