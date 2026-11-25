"""Exact contact times for a client with per-release deadlines and a discrete public availability calendar."""

from collections import deque
from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True)
class Plan:
    cost: int
    contacts: tuple
    modes: tuple


def earliest_left(dates,deadlines,span=None):
    n=len(dates)-1
    require(n>=0 and len(deadlines)==n and all(a<b for a,b in zip(dates,dates[1:]))
            and all(x>=dates[i+1] for i,x in enumerate(deadlines)) and (span is None or span>0),
            "invalid original release clocks or service deadlines")
    # Release i with deadline less than t_j must already have been served at the start index.
    # Rightmost expired release equals rightmost expired suffix minimum. These
    # minima are nondecreasing, including when the original deadlines are not.
    suffix=list(deadlines)
    for i in range(n-2,-1,-1):
        suffix[i]=min(suffix[i],suffix[i+1])
    row=[0];old=0
    for j in range(1,n+1):
        while old<n and suffix[old]<dates[j]: old+=1
        row.append(max(old,0 if span is None else j-span))
    return row


def _finish(prev,costs):
    at=len(costs)-1
    if costs[at] is None: return None
    used=[]; modes=[]
    while at:
        used.append(at)
        at,kind=prev[at]
        modes.append(kind)
    return Plan(costs[-1],tuple(reversed(used)),tuple(reversed(modes)))


def fewest_contacts(dates,deadlines,available):
    """Only newly arrived demands and the next known available slot are inspected at each contact."""
    last=len(dates)-1
    if last==0: return ()
    slots=sorted(set(available))
    if not slots or slots[-1]!=last: return None
    seen=0; pending=None; result=[]
    for k,j in enumerate(slots):
        require(seen<j<=last,"invalid contact slot")
        for i in range(seen,j):
            d=deadlines[i]
            require(d>=dates[i+1],"deadline before availability")
            pending=d if pending is None else min(pending,d)
        seen=j
        if pending<dates[j]: return None
        if k+1==len(slots) or pending<dates[slots[k+1]]:
            result.append(j)
            pending=None
    return tuple(result)


def measured(table,left,available):
    """Arbitrary real whole-packet prices on pairs plus arbitrary time-dependent modes."""
    n=len(left)-1
    allowed=set(available)
    costs=[None]*(n+1); costs[0]=0
    prev=[None]*(n+1)
    for j in range(1,n+1):
        if j not in allowed: continue
        choices=[(costs[i]+amount,i,mode) for i in range(left[j],j) if costs[i] is not None
                 for mode,amount in table.get((i,j),{}).items()]
        if choices:
            amount,i,mode=min(choices)
            costs[j]=amount;prev[j]=(i,mode)
    return _finish(prev,costs)


def separable(tariffs,left,available):
    """One monotone deque per arm with price end[j]+start[i]; infinities exclude an endpoint."""
    n=len(left)-1
    require(left[0]==0 and list(left)==sorted(left) and all(0<=v<=j for j,v in enumerate(left)),
            "invalid admissibility envelope")
    allowed=set(available)
    modes=list(tariffs)
    windows={m:deque() for m in modes}
    costs=[None]*(n+1);costs[0]=0
    prev=[None]*(n+1)
    for j in range(1,n+1):
        choices=[]
        for mode,(start,end) in tariffs.items():
            queue=windows[mode]
            i=j-1
            if costs[i] is not None and start[i] is not None:
                amt=costs[i]+start[i]
                while queue and queue[-1][0]>amt: queue.pop()
                queue.append((amt,i))
            while queue and queue[0][1]<left[j]: queue.popleft()
            if j in allowed and queue and end[j] is not None:
                choices.append((queue[0][0]+end[j],queue[0][1],mode))
        if choices:
            amount,i,mode=min(choices)
            costs[j]=amount;prev[j]=(i,mode)
    return _finish(prev,costs)
