"""Offline minimum with a real contiguous raw prefix acquired only by earlier contacts."""

from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Choice:
    cost:int
    contacts:tuple
    modes:tuple
    raw_epochs:tuple


def finish(cost,parents,n):
    if not cost[n]: return None
    value,h=min((v,h) for h,v in cost[n].items())
    path=[]
    j=n
    while j:
        i,g,mode=parents[j,h]
        path.append((j,mode,h))
        j,h=i,g
    path.reverse()
    return Choice(value,tuple(a for a,_,_ in path),tuple(b for _,b,_ in path),tuple(c for _,_,c in path))


def optimize(n,allowed,left,source,raw,after=None,*,cache_cap=None,request_cost=None):
    """source[h,i,j], raw[h,j] contain real arm prices; the raw packet checks its held directory at i."""
    cap=n if cache_cap is None else cache_cap
    assert 0<=cap<=n
    cost=[{} for _ in range(n+1)];cost[0][0]=0
    parents={}
    for j in range(1,n+1):
        if j not in allowed: continue
        for i in range(left[j],j):
            for h,paid in cost[i].items():
                nxt=h if after is None else min(cap,after.get((h,i,j),h))
                fee=0 if request_cost is None else request_cost[h,i,j]
                for modes,k in ((source.get((h,i,j),{}),nxt),(raw.get((h,j),{}),min(j,cap))):
                    for mode,amount in modes.items():
                        trial=paid+amount+fee
                        if k not in cost[j] or trial<cost[j][k]:
                            cost[j][k]=trial;parents[j,k]=(i,h,mode)
    return finish(cost,parents,n)


def separable(n,allowed,left,tariffs,raw):
    """O(K E²) when K source-only arms preserve h and have price open[i]+close[j]."""
    cost=[{} for _ in range(n+1)];cost[0][0]=0
    parents={}
    queues={}
    for j in range(1,n+1):
        i=j-1
        for h,v in cost[i].items():
            for mode,b in [(None,0),*((m,s[i]) for m,(s,e) in tariffs.items())]:
                if b is None: continue
                q=queues.setdefault((h,mode),deque())
                while q and q[-1][0]>v+b: q.pop()
                q.append((v+b,i))
        for (h,mode),q in queues.items():
            while q and q[0][1]<left[j]: q.popleft()
            if j not in allowed or not q: continue
            paid,i=q[0]
            options=raw.get((h,j),{}) if mode is None else {mode:tariffs[mode][1][j]}
            for arm,amount in options.items():
                if amount is None: continue
                target=j if mode is None else h
                trial=paid+amount
                if target not in cost[j] or trial<cost[j][target]:
                    cost[j][target]=trial;parents[j,target]=(i,h,arm)
    return finish(cost,parents,n)
