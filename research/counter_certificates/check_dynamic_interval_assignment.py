"""Audit all replay thresholds against complete enumeration and repeated independent static interval planning."""

from bisect import bisect_left,bisect_right
from itertools import product
import gc
import json
from pathlib import Path
from random import Random
from time import process_time
import tracemalloc

from dynamic_interval_assignment import IntervalAssignment,sweep
from dynamic_predecessor_assignment import CompactIntervalAssignment
from packed_digit_runs import require
from term_interval_portfolio import Period,optimum


AREA=Path('tmp/dynamic-interval-assignment-2026-11-24')


def price(choices,left,right,fees,licence):
    mask=0
    total=0
    for i,c in enumerate(choices):
        if c is not None:
            if fees[i][c] is None:
                return None
            mask|=1<<c
            total+=fees[i][c]
    if licence[mask] is None:
        return None
    for c,terms in enumerate((left,right)):
        for p in terms:
            if any(choices[j]==c for j in range(p.first,p.last+1)):
                total+=p.weight
    return total+licence[mask]


def brute(active,left,right,fees,licence):
    opts=[(0,1) if x else (None,) for x in active]
    return min((v for q in product(*opts) if (v:=price(q,left,right,fees,licence)) is not None),default=None)


def compare(machine,active,left,right,fees,licence):
    target=brute(active,left,right,fees,licence)
    require(machine.cost()==target,'dynamic assignment differs from enumeration')
    q=machine.plan()
    if target is None:
        require(q is None,'returned a plan for infeasible sources')
    else:
        require(tuple(c is not None for c in q)==tuple(active) and price(q,left,right,fees,licence)==target,
                'recovered a different assignment or incorrect price')


def exhaustive():
    subsets=[(a,b) for a in range(3) for b in range(a,3)]
    fees=[(0,1),(1,0),(0,0)]
    licence=(0,3,1,2)
    cases=0
    for bits in range(1<<12):
        terms=[[Period(a,b,1+(a+2*b)%3) for j,(a,b) in enumerate(subsets) if bits>>(c*6+j)&1] for c in (0,1)]
        machine=IntervalAssignment(3,*terms,fees=fees,licence=licence)
        previous=7
        for j in range(8):
            state=7^(j^(j>>1))
            if state!=previous:
                i=(state^previous).bit_length()-1
                machine.set_active(i,bool(state>>i&1))
            active=tuple(bool(state>>i&1) for i in range(3))
            compare(machine,active,*terms,fees,licence)
            previous=state
            cases+=1
    return cases


def random_cases():
    rng=Random(73842)
    points=0
    for j in range(500):
        m=rng.randrange(9)
        left,right=([Period(a,b,rng.randrange(7)*(1<<96 if j%19==0 else 1)) for a in range(m) for b in range(a,m)
                     if rng.randrange(6)==0] for c in (0,1))
        fees=[(rng.choice((0,1,None)),rng.choice((0,2,None))) for _ in range(m)]
        licence=tuple(rng.choice((0,1,3,None)) for _ in range(4))
        expires=[rng.randrange(m+2) for _ in range(m)]
        raw=[(h,rng.choice((None,0,0,3,1<<100))) for h in range(m+3)]
        out=sweep(expires,left,right,raw,fees=fees,licence=licence)
        curve=[]
        for h,p in raw:
            active=[e>h for e in expires]
            n=brute(active,left,right,fees,licence)
            curve.append((h,None if n is None or p is None else n+p))
        require(list(out.curve)==curve,'threshold curve differs from brute force')
        best=min(((v,h) for h,v in curve if v is not None),default=(None,None))
        require((out.cost,out.cutoff)==best,'different minimum or tie-breaking cutoff')
        if out.cost is not None:
            q=out.choices
            require(all((c is not None)==(e>out.cutoff) for c,e in zip(q,expires,strict=True))
                    and price(q,left,right,fees,licence)+dict(raw)[out.cutoff]==out.cost,'incorrect selected-cut witness')
        points+=len(raw)
    require(sweep((),(),(),()).curve==(),'empty price menu')
    return points


def static(expires,h,left,right,fees,used,common=0,*,reconstruct=False):
    """Repeated reference algorithm. Fixed native charges are payable once per nonempty used side."""
    active=[i for i,e in enumerate(expires) if e>h]
    m=len(active)
    if not m:
        return (common,tuple([None]*len(expires))) if reconstruct else common
    inf=1+sum(p.weight for p in (*left,*right))+sum(sum(x or 0 for x in costs) for costs in fees)+sum(used)
    pay=[tuple(inf if v is None else v for v in fees[i]) for i in active]
    sides=[]
    for c,periods in enumerate((left,right)):
        cut={}
        for j,p in enumerate(periods):
            a=bisect_left(active,p.first)
            b=bisect_right(active,p.last)
            if a<b:
                cut[c,j]=Period(a,b-1,p.weight)
        if used[c]:
            cut[c,-1]=Period(0,m-1,used[c])
        sides.append(cut)
    ans=optimum(m,*sides,fees=pay)
    value=None if ans.cost>=inf else common+ans.cost
    if not reconstruct:
        return value
    if value is None:
        return None,None
    choices=[None]*len(expires)
    for i,color in zip(active,ans.choices,strict=True):
        choices[i]=color
    return value,tuple(choices)


def bench(m,left,right,expires,fees,used,raw):
    licence=(0,used[0],used[1],sum(used))
    before=process_time()
    machine=IntervalAssignment(m,left,right,fees=fees,licence=licence)
    setup=process_time()-before
    initial_entries=machine.entries()
    at_build=machine.relaxations
    by=sorted(range(m),key=expires.__getitem__)
    j=0
    curve=[]
    before=process_time()
    for h,p in raw:
        while j<m and expires[by[j]]<=h:
            machine.set_active(by[j],False)
            j+=1
        v=machine.cost()
        curve.append((h,None if v is None else v+p))
    updates=process_time()-before
    before=process_time()
    gold=[]
    for h,p in raw:
        v=static(expires,h,left,right,fees,used)
        gold.append((h,None if v is None else v+p))
    repeated=process_time()-before
    before=process_time()
    optimum=sweep(expires,left,right,raw,fees=fees,licence=licence)
    full_sweep=process_time()-before
    before=process_time()
    large=sweep(expires,left,right,raw,fees=fees,licence=licence,compact=False)
    large_time=process_time()-before
    small=CompactIntervalAssignment(m,left,right,fees=fees,licence=licence)
    small_entries=small.entries()
    small_build=small.relaxations
    for i in by:
        small.set_active(i,False)
    require(curve==gold==list(optimum.curve),'different repeated-static skyline or sweep curve')
    require(large.curve==optimum.curve and (large.cutoff,large.cost)==(optimum.cutoff,optimum.cost),
            'compressed and general boundary sweeps disagree')
    if optimum.cost is not None:
        require(price(optimum.choices,left,right,fees,licence)+dict(raw)[optimum.cutoff]==optimum.cost,'recovered a different native plan')
    allocations={}
    for label,implementation in [('full',IntervalAssignment),('compact',CompactIntervalAssignment)]:
        gc.collect()
        tracemalloc.start()
        measured=implementation(m,left,right,fees=fees,licence=licence)
        gc.collect()
        live,peak=tracemalloc.get_traced_memory()
        tracemalloc.stop()
        require(measured.cost()==static(expires,-1,left,right,fees,used),'memory measurement constructed a different initial assignment')
        allocations[label]=dict(retained_python_bytes=live,peak_python_bytes=peak)
        del measured
    return optimum,dict(atoms=m,intervals=len(left)+len(right),points=len(raw),crossing_starts=machine.max_crossing,
                        max_boundary_states=machine.max_states,initial_entries=initial_entries,
                        build_combinations=at_build,update_combinations=machine.relaxations-at_build,
                        compact_initial_entries=small_entries,compact_max_states=small.max_states,
                        compact_build_combinations=small_build,compact_update_combinations=small.relaxations-small_build,
                        setup_cpu=setup,sweep_cpu=updates,full_boundary_sweep_with_plan_cpu=large_time,
                        full_sweep_with_plan_cpu=full_sweep,repeated_static_cpu=repeated,planner_allocations=allocations)


def timing():
    rng=Random(514)
    rows=[]
    for m in (96,288,864):
        # Small nonlaminar proper interval families. Chronological expiry permutes their common order.
        terms=[[Period(i,min(m-1,i+1+(i//7+c)%4),1+(i+c)%4) for i in range(c,m,3)] for c in (0,1)]
        expires=list(range(1,m+1))
        rng.shuffle(expires)
        fees=[(i%3,(i+1)%3) for i in range(m)]
        raw=[(h,(3*h*h)//max(1,m)) for h in range(m+1)]
        out,info=bench(m,*terms,expires,fees,(2,4),raw)
        rows.append(dict(info,cost=out.cost,cutoff=out.cutoff,left=out.choices.count(0),right=out.choices.count(1)))
    return rows


if __name__=='__main__':
    result=dict(exhaustive=exhaustive(),random_cutoffs=random_cases(),measurement=timing())
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/'independent.json').write_text(json.dumps(result,indent=2)+'\n')
    print(result,flush=True)
