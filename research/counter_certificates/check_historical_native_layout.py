"""Brute-force layout and temporal-page optima; include genuine skips caused by later key births."""

from collections import Counter
from itertools import combinations
from random import Random

from historical_native_layout import NativeTopology,page_ranges
from native_block_shelves import shelves


def tree(n,rng):
    children=[]
    def add(size):
        i=len(children)
        children.append(())
        if size>1:
            left=rng.randrange(1,size)
            children[i]=(add(left),add(size-left))
        return i
    add(n)
    return NativeTopology(children)


def old_arcs(t,rng):
    order=[i for i,c in enumerate(t.children) if not c]
    rng.shuffle(order)
    arcs=Counter()
    for stop in range(1,len(order)+1):
        live=set(order[:stop])
        def select(i):
            if not t.children[i]:
                return i if i in live else None
            a,b=map(select,t.children[i])
            if a is None or b is None:
                return b if a is None else a
            # A positive base price plus visits on genuine edges at this release.
            arcs[i,a]+=rng.randrange(1,31)
            arcs[i,b]+=rng.randrange(1,31)
            return i
        select(0)
    return arcs


def spatial():
    rng=Random(113)
    count=strict=0
    for _ in range(130):
        top=tree(rng.randrange(2,8),rng)
        arcs=old_arcs(top,rng)
        cap=rng.randrange(114,401)
        def objective(owner):
            return 8*len(set(owner))+sum(w for (a,b),w in arcs.items() if owner[a]!=owner[b])
        owner,price=top.partition(arcs,cap)
        n=len(owner)
        best=sum(arcs.values())+8*n
        for mask in range(1<<(n-1)):
            ids=[0]
            for i in range(1,n):
                ids.append(i if mask>>(i-1)&1 else ids[top.parent[i]])
            sizes=Counter()
            for i,x in enumerate(ids):
                sizes[x]+=82 if top.children[i] else 18
            if max(sizes.values())+32<=cap:
                best=min(best,objective(ids))
        assert price==objective(owner)==best
        static,_=top.partition(top.spread(arcs),cap)
        strict+=objective(static)>best
        count+=1
    assert strict
    return count,strict


def temporal():
    rng=Random(618)
    count=strict=0
    for _ in range(850):
        m=rng.randrange(1,10)
        active={}
        states=[]
        births=[]
        deaths=[]
        clock=0
        for t in range(m):
            added=dead=0
            for slot in rng.sample(range(5),rng.randrange(1,6)):
                size=(slot+1)*7
                if slot in active:
                    dead+=size
                active[slot]=clock,size
                added+=size
                clock+=1
            births.append(added)
            deaths.append(dead)
            states.append(set(active.values()))
        def weight(a,b):
            return 8+sum(w for _,w in set.union(*states[a:b]))
        cap=rng.randrange(max(weight(i,i+1) for i in range(m)),256)
        best=None
        for breaks in range(m):
            for cuts in combinations(range(1,m),breaks):
                prices=[weight(a,b) for a,b in zip((0,*cuts),(*cuts,m),strict=True)]
                if max(prices)<=cap:
                    value=sum(prices)
                    best=value if best is None else min(value,best)
        pages,price=page_ranges(births,deaths,cap)
        assert best==price==sum(weight(a,b) for a,b in pages)
        strict+=page_ranges(births,deaths,cap,greedy=True)[1]>price
        count+=1
    assert strict
    return count,strict


def physical():
    rng=Random(951)
    wins=0
    for _ in range(550):
        n=rng.randrange(1,10)
        sizes=[rng.randrange(1,10) for _ in range(n)]
        asks=[set(rng.sample(range(8),rng.randrange(8))) for _ in range(n)]
        cap=rng.randrange(max(sizes),21)
        fee=rng.randrange(1,40)
        def objective(groups):
            return cap*len(groups)+fee*sum(len(set.union(*asks[l:r])) for l,r in groups)
        best=None
        for mask in range(1<<(n-1)):
            cuts=[0,*[i for i in range(1,n) if mask>>(i-1)&1],n]
            groups=list(zip(cuts,cuts[1:]))
            if all(sum(sizes[l:r])<=cap for l,r in groups):
                cost=objective(groups)
                best=cost if best is None else min(cost,best)
        groups,price=shelves(sizes,asks,cap,fee)
        assert price==best==objective(groups)
        wins+=shelves(sizes,asks,cap,fee,greedy=True)[1]>price
    assert wins
    return 550,wins


if __name__=='__main__':
    print('spatial optima / strict old-edge gains',spatial())
    print('temporal optima / strict gains over maximal pages',temporal())
    print('physical optima / strict gains over next-fit',physical())
