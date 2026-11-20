"""Minimum proof publication cost with a cold budget for normalized and original suffixes."""

from bisect import bisect_right
from dataclasses import dataclass
from heapq import heappush,heappop
from itertools import accumulate

from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Plan:
    source: tuple
    directory: tuple
    cost: int


def _inputs(raw,normalized,source_cost,directory_cost,budget):
    n=len(raw)
    require(type(budget) is int and budget>=0 and all(len(v)==n for v in (normalized,source_cost,directory_cost)),
            "inconsistent publication cost dimensions")
    require(all(type(v) is int and v>0 for row in (raw,normalized) for v in row)
            and all(type(v) is int and v>=0 for row in (source_cost,directory_cost) for v in row),"invalid epoch prices")


def optimal(raw,normalized,source_cost,directory_cost,budget):
    """Return exact certificates at one-based end sizes, with directory publications also issuing the source."""
    _inputs(raw,normalized,source_cost,directory_cost,budget)
    n=len(raw)
    a=list(accumulate(raw,initial=0))
    b=list(accumulate(normalized,initial=0))
    best=[None]*(n+2)
    prior=[None]*(n+2)
    best[0]=0

    def sweep(d,end,record=None):
        # Only epochs up to d+budget can be covered without a new stable anchor.
        limit=min(n,d+budget)
        def reach(s):
            threshold=a[s]+budget-(b[s]-b[d])
            return bisect_right(a,threshold,lo=s,hi=limit+1)-1
        active=[(0,d,reach(d))]
        for t in range(d+1,min(end,limit+1)+1):
            while active and active[0][2]<t-1:
                heappop(active)
            if not active:
                return
            cost,last,_=active[0]
            if record is not None:
                record[t]=last
            yield t,cost
            if t<=n and t<=limit and b[t]-b[d]<=budget:
                heappush(active,(cost+source_cost[t-1],t,reach(t)))

    for d in range(n+1):
        for t,cost in sweep(d,n+1):
            charge=0 if t==n+1 else source_cost[t-1]+directory_cost[t-1]
            new=best[d]+cost+charge
            if best[t] is None or new<best[t]:
                best[t],prior[t]=new,d
    sources,directories=[],[]
    stop=n+1
    while stop:
        d=prior[stop]
        record={}
        for _ in sweep(d,stop,record):
            pass
        if stop<=n:
            sources.append(stop)
            directories.append(stop)
        s=record[stop]
        while s!=d:
            sources.append(s)
            s=record[s]
        stop=d
    return Plan(tuple(reversed(sources)),tuple(reversed(directories)),best[-1])


def online(raw,normalized,source_cost,directory_cost,budget):
    """Use separate half-budgets, without using future weights or charges."""
    _inputs(raw,normalized,source_cost,directory_cost,budget)
    sources,dirs=[],[]
    uncaptured=since_view=price=0
    raw_budget=budget//2
    for i,(r,w,cs,cd) in enumerate(zip(raw,normalized,source_cost,directory_cost,strict=True),1):
        uncaptured+=r
        since_view+=w
        if uncaptured>raw_budget:
            sources.append(i)
            uncaptured=0
            price+=cs
            if since_view>budget-raw_budget:
                dirs.append(i)
                since_view=0
                price+=cd
    return Plan(tuple(sources),tuple(dirs),price)


def audit(plan,raw,normalized,source_cost,directory_cost,budget):
    _inputs(raw,normalized,source_cost,directory_cost,budget)
    n=len(raw)
    sources,dirs=set(plan.source),set(plan.directory)
    require(tuple(sorted(sources))==plan.source and tuple(sorted(dirs))==plan.directory and dirs<=sources
            and all(1<=t<=n for t in sources),"invalid schedule")
    require(sum(source_cost[t-1] for t in sources)+sum(directory_cost[t-1] for t in dirs)==plan.cost,"wrong publication cost")
    raw_tail=normalized_tail=unsourced=0
    largest=0
    for t,(r,w) in enumerate(zip(raw,normalized,strict=True),1):
        raw_tail+=r
        unsourced+=w
        if t in sources:
            normalized_tail+=unsourced
            unsourced=raw_tail=0
        if t in dirs:
            normalized_tail=0
        largest=max(largest,raw_tail+normalized_tail)
    require(largest<=budget,"an original endpoint exceeds its cold budget")
    return largest
