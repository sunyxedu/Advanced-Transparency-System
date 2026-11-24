"""Minimum union of immutable publication terms over two canonical historical layouts."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Period:
    first: int
    last: int
    weight: int = 1


@dataclass(slots=True)
class Schedule:
    cost: int
    mandatory: int
    saved: int
    choices: list


class StartScores:
    """The nondominated final-run starts. Only gaps to the preceding live start are stored."""

    def __init__(self, epochs):
        n = epochs + 1
        self.parent = list(range(n))
        self.size = [1] * n
        self.floor = list(range(n))
        self.next = [0] * n
        self.gap = [0] * n
        self.last = 0
        self.best = 0

    def _root(self, i):
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def _drop(self, i):
        a, b = self._root(i-1), self._root(i)
        low = self.floor[a]
        if self.size[a] < self.size[b]:
            a,b = b,a
        self.parent[b] = a
        self.size[a] += self.size[b]
        self.floor[a] = low

    def append(self, i, score):
        if self.last and score <= self.best:
            self._drop(i)
            return
        self.next[self.last] = i
        self.gap[i] = score - self.best
        self.last, self.best = i, score

    def reward(self, until, amount):
        p = self.floor[self._root(until)]
        if not p or not amount:
            return
        q = self.next[p]
        while q and self.gap[q] <= amount:
            amount -= self.gap[q]
            self._drop(q)
            q = self.next[q]
        self.next[p] = q
        if q:
            self.gap[q] -= amount
        else:
            self.last = p
            self.best += amount


def optimum(epochs, left, right, *, fees=None, switch=0, switch_at=None):
    """Keys identify immutable terms. Each layout supplies one inclusive 0-indexed interval per key."""
    if type(epochs) is not int or epochs < 0 or type(switch) is not int or switch < 0:
        raise ValueError("invalid publication count or switch price")
    if fees is not None and (len(fees)!=epochs or any(len(pair)!=2 or any(type(x) is not int or x<0 for x in pair) for pair in fees)):
        raise ValueError("invalid per-publication tariffs")
    if switch_at is not None and (len(switch_at)!=epochs or any(type(x) is not int or x<0 for x in switch_at)):
        raise ValueError("invalid run-boundary prices")
    ends = [[] for _ in range(epochs+1)]
    total = mandatory = 0
    for key in left.keys() | right.keys():
        a, b = left.get(key), right.get(key)
        for v in (a,b):
            if v is not None and not (0<=v.first<=v.last<epochs and type(v.weight) is int and v.weight>=0):
                raise ValueError("invalid native lifetime")
        if a is not None and b is not None:
            if a.weight!=b.weight or max(a.first,b.first)>min(a.last,b.last):
                raise ValueError("a cross-layout term lacks a common compulsory publication")
            mandatory += a.weight
            total += a.weight
        else:
            v, saved_by = (a,1) if a is not None else (b,0)
            total += v.weight
            ends[v.last+1].append((saved_by,v.first+1,v.weight))
    if not epochs:
        return Schedule(0,0,0,[])
    state = [StartScores(epochs),StartScores(epochs)]
    start = [[0]*(epochs+1) for _ in range(2)]
    for t in range(1,epochs+1):
        before = state[0].best,state[1].best
        for c in range(2):
            state[c].append(t,0 if t==1 else before[1-c]-(switch if switch_at is None else switch_at[t-1]))
        for c,l,w in ends[t]:
            state[c].reward(l,w)
        if fees is not None:
            for c in range(2):
                state[c].best -= fees[t-1][c]
        for c in range(2):
            start[c][t] = state[c].last
    c = int(state[1].best > state[0].best)
    score = state[c].best
    choices = [0]*epochs
    t = epochs
    while t:
        a = start[c][t]
        choices[a-1:t] = [c]*(t-a+1)
        t,c = a-1,1-c
    return Schedule(total-score,mandatory,score,choices)


def price(choices,left,right,*,fees=None,switch=0,switch_at=None):
    prefix = [0]
    for c in choices:
        if c not in (0,1):
            raise ValueError("unknown layout")
        prefix.append(prefix[-1]+c)
    paid = {}
    for side,periods in enumerate((left,right)):
        for k,v in periods.items():
            ones = prefix[v.last+1]-prefix[v.first]
            if (ones if side else v.last-v.first+1-ones):
                paid[k]=v.weight
    return (sum(paid.values())+sum(switch if switch_at is None else switch_at[i] for i,(a,b) in enumerate(zip(choices,choices[1:]),1) if a!=b)
            +(sum(f[c] for f,c in zip(fees,choices,strict=True)) if fees is not None else 0))


def dag_intervals(roots,nodes):
    E=len(roots);N=len(nodes)
    first,last,hits=[E]*N,[-1]*N,[0]*N
    for e,r in enumerate(roots):
        if r:
            first[r]=min(first[r],e);last[r]=e;hits[r]+=1
    merged={}
    for i in range(N-1,0,-1):
        if not hits[i]:continue
        a,b,h=nodes[i]
        if h is None:continue
        if h in merged:
            lo,hi,count=merged[h]
            merged[h]=min(lo,first[i]),max(hi,last[i]),count+hits[i]
        else:
            merged[h]=first[i],last[i],hits[i]
        if not (0<a<i and 0<b<i):raise ValueError("native output lacks actual prior operands")
        for child in (a,b):
            first[child]=min(first[child],first[i])
            last[child]=max(last[child],last[i])
            hits[child]+=hits[i]
    if any(hi-lo+1!=count for lo,hi,count in merged.values()):
        raise ValueError('history violates the contiguous native-term contract')
    return {h:Period(a,b) for h,(a,b,_) in merged.items()}


if __name__ == '__main__':
    from itertools import product
    from random import Random
    rnd=Random(28465)
    num=0
    for e in range(1,10):
        for _ in range(110):
            rows=[{},{}]
            for j in range(rnd.randrange(1,25)):
                k=rnd.randrange(1,18); side=rnd.randrange(2)
                if k in rows[0] or k in rows[1]: continue
                a=rnd.randrange(e); b=rnd.randrange(a,e); w=rnd.randrange(7)
                rows[side][k]=Period(a,b,w)
                if rnd.randrange(3)==0:
                    p=rnd.randrange(a,b+1)
                    rows[1-side][k]=Period(rnd.randrange(p+1),rnd.randrange(p,e),w)
            fees=[(rnd.randrange(6),rnd.randrange(6)) for _ in range(e)]
            switch=rnd.randrange(5)
            fit=optimum(e,*rows,fees=fees,switch=switch)
            best=min(price(z,*rows,fees=fees,switch=switch) for z in product((0,1),repeat=e))
            assert price(fit.choices,*rows,fees=fees,switch=switch)==fit.cost==best
            num+=1
    print(num,"exact history costs and reconstructed schedules")
