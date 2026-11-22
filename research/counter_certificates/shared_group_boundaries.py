"""Minimal common calendar hints for refolding complete original per-key normalized groups."""

from bisect import bisect_left
from dataclasses import dataclass

from compact_snapshot_hash import put_points,get_points
from monotone_graph import Reader
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Cuts:
    positions:tuple
    baseline:tuple
    selected:tuple
    allowed:tuple
    disjoint_lb:tuple

    def wire(self):
        """Choose positive or complementary allowed hints in the publicly known pool of non-free gaps."""
        options=[]
        free=set(self.baseline)
        domain=[i for i in range(1,len(self.positions)) if i not in free]
        rank={p:j for j,p in enumerate(domain)}
        for guess in (self.selected,self.allowed):
            forward=sorted(rank[p] for p in guess if p not in free)
            positive=set(forward)
            inverse=[i for i in range(len(domain)) if i not in positive]
            for flag,ids in enumerate((forward,inverse)):
                options.append(bytes([flag])+(put_points(ids) if ids else b''))
        return min(options,key=lambda p:(len(p),p))


def slots(points,raw_cuts):
    return tuple(sorted({j for cut in raw_cuts for j in (bisect_left(points,cut),) if 0<j<len(points)}))


def solve(by_key,which,free_cuts):
    """which(key,p) is the genuine original group identifier. Empty, singleton and overlapping histories are allowed."""
    allp=tuple(sorted({p for seq in by_key.values() for p in seq}))
    rank={p:i for i,p in enumerate(allp)}
    free=slots(allp,free_cuts)
    banned=[0]*(len(allp)+1)
    needed=[]
    # Store the strongest left endpoint for each right endpoint. This is sufficient for the greedy sweep.
    max_left=[0]*len(allp)
    for k,seq in by_key.items():
        require(all(type(p) is int and p>=0 for p in seq) and all(a<b for a,b in zip(seq,seq[1:])),
                'unordered original chronology')
        for p,q in zip(seq,seq[1:]):
            l,r=rank[p]+1,rank[q]
            if which(k,p)==which(k,q):
                banned[l]+=1;banned[r+1]-=1
            else:max_left[r]=max(l,max_left[r])
    allowed=[];active=0
    last_allowed=[0]*len(allp)
    last_free=[0]*len(allp)
    public=set(free)
    for end in range(1,len(allp)):
        active+=banned[end]
        if not active:allowed.append(end)
        require(not active or end not in public,'a claimed free cutoff splits a genuine native group')
        last_allowed[end]=allowed[-1] if allowed else 0
        last_free[end]=end if end in public else last_free[end-1]
        if max_left[end] and last_free[end]<max_left[end]:needed.append((max_left[end],end))
    hints=[];lower=[]
    for a,b in needed:
        if not hints or hints[-1]<a:
            h=last_allowed[b]
            require(h>=a,'inconsistent original groups')
            hints.append(h);lower.append((a,b,h))
    return Cuts(allp,free,tuple(hints),tuple(allowed),tuple(lower))


def read(allp,free_cuts,wire):
    require(type(wire) is bytes and wire and wire[0]<2,'invalid group boundary hint')
    base=set(slots(allp,free_cuts))
    domain=[j for j in range(1,len(allp)) if j not in base]
    r=Reader(wire[1:]);ids=set(get_points(r,len(domain),len(domain))) if r.data else set()
    r.done()
    return tuple(allp[j] for j in sorted(base|{j for i,j in enumerate(domain) if (i in ids)!=bool(wire[0])}))


def check():
    from itertools import combinations
    from random import Random
    rng=Random(67358)
    for trial in range(1000):
        n=rng.randrange(1,10)
        marks=sorted(rng.sample(range(n+1),rng.randrange(n+2)))
        by={k:sorted(rng.sample(range(n),rng.randrange(n+1))) for k in range(4)}
        free=rng.sample(marks,rng.randrange(len(marks)+1))
        def group(k,p):return sum(x<=p for x in marks)
        c=solve(by,group,free)
        add=[j for j in c.allowed if j not in c.baseline]
        def feasible(raw):
            return all((group(k,p)==group(k,q))==not_between(raw,p,q) for k,ps in by.items() for p,q in zip(ps,ps[1:]))
        def not_between(raw,p,q): return not any(p<x<=q for x in raw)
        expected=next(t for t in range(len(add)+1) if any(feasible([*free,*(c.positions[i] for i in pick)]) for pick in combinations(add,t)))
        assert len(c.selected)==len(c.disjoint_lb)==expected and feasible(read(c.positions,free,c.wire()))
    print('1,000 exact shared-calendar comparisons passed')


if __name__=='__main__':check()
