"""Verify the equal-width physical publication schedule for the offline hard-range reduction."""

from hashlib import sha256
from itertools import combinations
from math import ceil
from pathlib import Path
from random import Random
import json

from check_lifetime_transpose import lifetimes
from lifetime_transpose import History,verify
from packed_digit_runs import require


def token(*v):return sha256(str(v).encode()).digest()


def one(d,s,seed):
    m=d//2;n=ceil(m/s);keys=[token('key',k) for k in range(d)];dummies=keys[-s:]
    require(d%s==0 and m<=d-s,'infeasible fixed-width schedule')
    candidates=list(combinations(range(n),2));require(len(candidates)>=m,'not enough distinct nontrivial intervals')
    rng=Random(seed);rounds=3;physical=[{k:token('initial',k) for k in keys}];samples=[];extra=0;empties=0
    for r in range(rounds):
        # Fresh round boundary makes every selected nonempty term specific to this round.
        for i in range(0,d,s):physical.append({k:token(r,'reset',k) for k in keys[i:i+s]})
        ranges=rng.sample(candidates,m)
        if r==0:
            # Concentrate as many true beginnings as possible on a single date.
            ranges=sorted(candidates)[:m]
        transitions=[[] for _ in range(n)]
        for i,(a,b) in enumerate(ranges):
            transitions[a].append((keys[i],token(r,'middle',i)))
            if b+1<n:transitions[b+1].append((keys[i],token(r,'final',i)))
        emitted=0
        for t,edits in enumerate(transitions):
            batches=max(1,ceil(len(edits)/s));extra+=max(0,batches-1);empties+=int(not edits)
            for j in range(batches):
                actual=dict(edits[j*s:(j+1)*s]);padding=s-len(actual)
                for k in dummies[:padding]:actual[k]=token(r,t,j,k,'padding')
                require(len(actual)==s,'physical release has a repeated or absent key')
                emitted+=1;physical.append(actual)
            samples.append((len(physical)-1,r,t,tuple(ranges)))
        require(emitted<=n+2*m/s,'excess physical releases')
    history=History(len(physical),lifetimes(physical));state={};first_use=set()
    for date,edits in enumerate(physical):
        state.update(edits)
        if not date:continue
        stack=[history.current[date]];parents=set()
        while stack:
            p=stack.pop();pair=history.native.children[p]
            if not pair:continue
            for a in pair:
                terminal=history.native.objects.get(a)
                if terminal is not None and edits.get(terminal[0])==terminal[1]:parents.add(p)
                elif history.native.children[a]:stack.append(a)
        require(len(parents)>=ceil(s/2) and not first_use.intersection(parents),'missing fresh physical native joins')
        first_use.update(parents)
    checks=0
    for date,r,t,ranges in samples:
        for i,(a,b) in enumerate(ranges):
            actual=verify(history.roots[date],keys[i],history.open(date,keys[i]))
            require((actual==token(r,'middle',i))==(a<=t<=b),'selected native root has a wrong designated logical lifetime')
            checks+=1
    return dict(keys=d,width=s,intervals_per_round=m,logical_dates_per_round=n,rounds=rounds,subsequent_releases=len(physical)-1,
                split_releases_above_one=extra,empty_logical_dates=empties,marked_roots=len(samples),verified_middle_memberships=checks,
                distinct_required_first_live_parents=len(first_use),minimum_required_by_width=(len(physical)-1)*ceil(s/2))


if __name__=='__main__':
    out=[one(*p) for p in ((40,2,9162),(96,3,144),(128,4,464),(180,6,189))]
    folder=Path('tmp/lifetime-transpose-2026-11-23');folder.mkdir(exist_ok=True,parents=True)
    (folder/'density-packing.json').write_text(json.dumps(out,indent=2)+'\n')
    print([(v['width'],v['marked_roots'],v['verified_middle_memberships']) for v in out])
