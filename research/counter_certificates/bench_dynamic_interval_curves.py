"""Compare complete native planning curves in pinned fresh processes, also reusing each unchanged static optimum."""

from bisect import bisect_right
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from time import process_time

from check_dynamic_interval_assignment import AREA,price,static
from dynamic_interval_assignment import Sweep,sweep
from packed_digit_runs import require
from term_interval_portfolio import Period,StartScores


def _skyline(expires,h,left,right,fees,used,infinity):
    # Direct linear rearrangement of each interval's endpoints into active rank order.
    order=[]
    prefix=[0]
    for i,e in enumerate(expires):
        if e>h:
            order.append(i)
        prefix.append(len(order))
    n=len(order)
    if not n:
        return 0
    ends=[[] for _ in range(n+1)]
    total=0
    for c,scope in enumerate((left,right)):
        for v in scope:
            a,b=prefix[v.first],prefix[v.last+1]
            if a<b:
                total+=v.weight
                ends[b].append((1-c,a+1,v.weight))
        if used[c]:
            total+=used[c]
            ends[n].append((1-c,1,used[c]))
    states=[StartScores(n),StartScores(n)]
    for j,idx in enumerate(order,1):
        s0,s1=states
        a,b=s0.best,s1.best
        s0.append(j,b)
        s1.append(j,a)
        for c,lo,w in ends[j]:
            states[c].reward(lo,w)
        for c,v in enumerate(fees[idx]):
            states[c].best-=infinity if v is None else v
    value=total-max(s.best for s in states)
    return None if value>=infinity else value


def cached(expires,left,right,points,fees,used):
    expiries=sorted(set(expires))
    bound=1+sum(p.weight for p in (*left,*right))+sum(sum(x or 0 for x in f) for f in fees)+sum(used)
    previous=-1
    curve=[]
    best=None
    rebuilds=0
    value=None
    for h,raw in points:
        state=bisect_right(expiries,h)
        if state!=previous:
            value=_skyline(expires,h,left,right,fees,used,bound)
            previous=state
            rebuilds+=1
        total=None if raw is None or value is None else raw+value
        curve.append((h,total))
        if total is not None and (best is None or total<best[0]):
            best=total,h,raw
    if best is None:
        return Sweep(tuple(curve),None,None,None),rebuilds
    v,q=static(expires,best[1],left,right,fees,used,reconstruct=True)
    require(v+best[2]==best[0],'price-only skyline returned a different witness')
    return Sweep(tuple(curve),best[0],best[1],q),rebuilds


def trial(path,mode,core):
    os.sched_setaffinity(0,{core})
    sample=json.loads(Path(path).read_bytes())
    cfg=sample['input']
    left,right=([Period(*row) for row in cfg[c]] for c in ('left','right'))
    expires=[p+1 for _,p in sample['atoms']]
    pts=cfg['raw_cutoff_prices']
    fees,licence=cfg['fees'],cfg['licence']
    require(licence[0]==0 and sum(licence[1:3])==licence[3],'cached reference expects per-used-source price')
    tic=process_time()
    if mode=='static':
        out,events=cached(expires,left,right,pts,fees,licence[1:3])
    else:
        out=sweep(expires,left,right,pts,fees=fees,licence=licence,compact=mode=='compact')
        events=None
    elapsed=process_time()-tic
    require(out.curve==tuple(tuple(v) for v in sample['curve']) and out.cost==sample['cost']
            and price(out.choices,left,right,fees,licence)+dict(pts)[out.cutoff]==out.cost,'fresh planner changed the original objective')
    print(json.dumps(dict(cpu=elapsed,events=events,cutoff=out.cutoff,cost=out.cost)))


def compare(name,core):
    path=AREA/(name+'.json')
    script=Path(__file__).resolve()
    modes=['compact','static','full']
    trials={mode:[] for mode in modes}
    for j in range(3):
        for mode in modes[j:]+modes[:j]:
            child=subprocess.run([sys.executable,script,'trial',path,mode,str(core)],capture_output=True)
            require(child.returncode==0,child.stderr.decode(errors='replace'))
            trials[mode].append(json.loads(child.stdout))
    out=dict(case=name,core=core,measurements={mode:median(v['cpu'] for v in values) for mode,values in trials.items()},
             unique_static_rebuilds=trials['static'][0]['events'],trials=trials)
    (AREA/(name+'-fresh.json')).write_text(json.dumps(out,indent=2)+'\n')
    print(name,out['unique_static_rebuilds'],out['measurements'],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='trial':
        trial(sys.argv[2],sys.argv[3],int(sys.argv[4]))
    else:
        compare(sys.argv[1],int(sys.argv[2]))
