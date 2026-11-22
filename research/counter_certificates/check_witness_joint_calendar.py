"""Check joint source publication against all allowed reference calendars and all underlying native subtrees."""

import argparse
from dataclasses import asdict
from itertools import product
from math import comb
import json
from pathlib import Path
from random import Random
from time import perf_counter

from check_witness_deadline_optimum import brute,depths
from scaled_go_direct_source import CALENDAR
from witness_joint_calendar import optimal
from witness_fast_calendar import eager_fast,optimal_fast
from witness_subtree_deadlines import plan


def minimum(heads,deadlines,h,head_cost,local,mandatory,eager):
    result=None
    for mask in range(1<<(len(heads)-1)):
        subset=[v for i,v in enumerate(heads) if i==len(heads)-1 or mask>>i&1]
        if not set(mandatory)<={n for _,n in subset}:continue
        a=0;ds={};valid=True
        for time,n in subset:
            for i in range(a,n):
                valid=valid and time<=deadlines[i];ds[i]=time if eager else deadlines[i]
            a=n
        if valid:
            val=sum(head_cost[n] for _,n in subset)+local*brute(subset,ds,h,{n for _,n in subset})
            result=val if result is None else min(result,val)
    return result


def family():
    checks=0
    for k in range(9):
        for ell in range(k+1):
            g=1<<ell;N=1<<k;R=N//g;heads=[(x,x) for x in range(g,N+1,g)]
            d={i:(i//g+1)*g for i in range(N)}
            for h in range(k+2):
                extra=(N//(1<<h) if h<ell else sum(comb(k-ell,j) for j in range(h-ell+1,k-ell+1)))
                if h>=ell:assert all(depths(n)[n-1]==ell+(n//g-1).bit_count() for _,n in heads)
                assert len(plan(heads,d,h).seals)==extra;checks+=1
    return checks


def exhaustive():
    rng=Random(181299);checks=0;non_eager=None;max_labels=0
    problems=[]
    for n in range(1,6):
        for ds in product((0,1,4),repeat=n):
            problems.append(([(i,i) for i in range(1,n+1)],tuple(i+d for i,d in enumerate(ds,1)),rng.randrange(3),
                             {k:(1 if n%2 else (k*3)%5+1) for k in range(1,n+1)},1 if n%2 else 3,()))
    for _ in range(550):
        n=rng.randrange(1,9);allowed=[i for i in range(1,n+1) if i==n or rng.randrange(4)]
        heads=[(3*i,i) for i in allowed];d=tuple(3*(i+1)+rng.randrange(14) for i in range(n))
        prices={i:rng.randrange(1,8) for i in allowed};mandatory=tuple(i for i in allowed if rng.randrange(7)==0)
        problems.append((heads,d,rng.randrange(4),prices,rng.randrange(1,5),mandatory))
    for heads,d,h,prices,local,mandatory in problems:
        costs=[]
        for eager in (False,True):
            best=minimum(heads,d,h,prices,local,mandatory,eager)
            if not eager:
                try:quick=optimal_fast(heads,d,h,head_cost=prices,subtree_cost=local,mandatory=mandatory).cost
                except ValueError:quick=None
                assert quick==best,(heads,d,h,prices,local,mandatory,quick,best)
            elif not mandatory:
                try:quick=eager_fast(heads,d,h,head_cost=prices,subtree_cost=local).cost
                except ValueError:quick=None
                assert quick==best,(heads,d,h,quick,best)
            try:out=optimal(heads,d,h,head_cost=prices,subtree_cost=local,mandatory=mandatory,eager=eager)
            except ValueError:
                assert best is None;continue
            assert out.cost==best,(heads,d,h,prices,local,mandatory,eager,out,best)
            max_labels=max(max_labels,out.max_labels);costs.append(best)
            checks+=1
        if len(costs)==2:
            assert costs[0]<=costs[1]
            if costs[0]<costs[1] and non_eager is None:non_eager=dict(heads=heads,deadlines=d,height=h,prices=prices,local=local,costs=costs)
    for _ in range(300):
        n=rng.randrange(9,65);heads=[(2*i,i) for i in range(1,n+1) if i==n or rng.randrange(4)]
        d=[2*(i+1)+rng.randrange(8,34) for i in range(n)];h=rng.randrange(7);prices={i:rng.randrange(1,12) for _,i in heads}
        local=rng.randrange(1,8);mandatory={i for _,i in heads if rng.randrange(9)==0}
        try:reference=optimal(heads,d,h,head_cost=prices,subtree_cost=local,mandatory=mandatory).cost
        except ValueError:reference=None
        try:fast=optimal_fast(heads,d,h,head_cost=prices,subtree_cost=local,mandatory=mandatory).cost
        except ValueError:fast=None
        assert fast==reference,(n,heads,d,h,prices,local,mandatory,fast,reference)
    return dict(joint_feasible_optima=checks,problems=len(problems),additional_accelerated_crosschecks=300,exercised_maximum_nondominated_labels=max_labels,
                cheaper_delayed_example=non_eager,closed_form_checks=family())


def comparison():
    times=tuple(CALENDAR);candidates=[(t,i) for i,t in enumerate(times,1)];small=next(i for i,t in enumerate(times,1) if t==45056)
    out={}
    for slack in (0,64,256,1024):
        d=[a+slack+(0 if slack==0 else 16*(i%5)) for i,a in enumerate(times)]
        for h in (0,2,4,6,8):
            for label,alpha,beta in [('equal',1,1),('one_log_three_witnesses',4,3)]:
                t=perf_counter();best=optimal(candidates,d,h,head_cost=alpha,subtree_cost=beta);elapsed=perf_counter()-t
                start=perf_counter();accelerated=optimal_fast(candidates,d,h,head_cost=alpha,subtree_cost=beta);fast_time=perf_counter()-start
                assert best.cost==accelerated.cost
                eager=optimal(candidates,d,h,head_cost=alpha,subtree_cost=beta,eager=True)
                sample={}
                for g in (1,4,16):
                    reference=[r for r in candidates if r[1]<=small or (r[1]-small)%g==0 or r[1]==len(times)]
                    try:s=plan(reference,dict(enumerate(d)),h)
                    except ValueError:sample[g]=None;continue
                    sample[g]=dict(full=len(reference),extra=len(s.seals),total=alpha*len(reference)+beta*len(s.seals))
                out[f'{slack}-{h}-{label}']=dict(exact=asdict(best),eager=asdict(eager),comparison=sample,
                    fast_time=fast_time,fast_transitions=accelerated.transitions,
                    measured_planning_seconds=elapsed,absolute_deadline='release+slack'+('+16*(zero_based_issuance%5)' if slack else ''))
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--measured-calendar',action='store_true');a=p.parse_args()
    print(json.dumps(comparison() if a.measured_calendar else exhaustive(),sort_keys=True))
