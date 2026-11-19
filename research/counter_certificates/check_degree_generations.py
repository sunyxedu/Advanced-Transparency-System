"""Verify degree-sized generations, their live-input space bound, and query path degree products."""

from bisect import bisect_right
from collections import Counter
from hashlib import shake_256
from math import prod
from random import Random

import balanced_history as balanced
from check_repeat_directory import atom
import repeat_directory as repeat


def inspect(arc, size, level=0):
    active = []
    stack = [arc.top]
    leaves = 0
    edges = 0
    while stack:
        node = stack.pop()
        if node.rank == 0:
            leaves += 1
            continue
        children = len(node.children)
        assert level == 0 or node.rank <= 2
        edges += children
        stack.extend(n for _,n in node.children)
        if isinstance(node.local,repeat.Archive):
            assert node.local.size == children and node.local.state.size < children
            if node.local.repeat:
                mass = node.local.state.size - node.local.state.lanes
                assert 0 < mass < children
                active.append((mass,node.local.repeat))
    if edges:
        assert edges <= 2*leaves-2
        assert leaves*(arc.p.bucket.capacity//2) <= size
    assert sum(m for m,_ in active)*(arc.p.bucket.capacity//2) <= 2*size
    counts = Counter({level:size})
    for mass,sub in active:
        counts.update(inspect(sub,mass,level+1))
    return counts


def path(arc, size, key, nested=False):
    node=arc.top
    degrees=[]
    asked=[]
    while node.rank:
        degrees.append(len(node.children))
        if isinstance(node.local,repeat.Archive):
            where=repeat.lane(arc.p,node.local.state,key)
            if where is not None and node.local.state.repeated & (1<<where):
                mass=node.local.state.size-node.local.state.lanes
                asked.append((node.local.repeat,mass))
        node=node.children[bisect_right(node.lows,key)-1][1]
    if degrees:
        q=arc.p.bucket.capacity//2
        assert prod(degrees)*q <= (1<<(len(degrees)-1))*size
    if nested:
        assert len(degrees)<=2
        assert prod(2*m for _,m in asked)<=max(1,size)
    for sub,m in asked:
        path(sub,m,key,True)


def capacity_heights():
    checked=0
    for g in range(6,4097):
        bits=(g+1)//2+1
        assert 2*(1<<(bits-1))**2 > 1<<g
        remaining=g
        rounds=0
        while remaining>5:
            remaining=(remaining+1)//2+1
            rounds+=1
        assert 1<<rounds <= g and rounds<=g.bit_length()
        checked+=1
    return checked


def stream():
    w=2048
    outer=repeat.degree_profile(w,6,30)
    arc=balanced.Archive(outer,Random(634))
    names=[int.from_bytes(shake_256(b"source-name"+i.to_bytes(2,"big")).digest(w//8),"big") for i in range(300)]
    # Include different full routes with the same short tag.
    names += list(range(14))
    records={}
    mass=checks=observations=0
    rng=Random(8702)
    def update(pos,ks):
        nonlocal mass
        n=atom(pos)
        prior=arc.root
        step=arc.add([(k,n) for k in ks])
        assert balanced.verify(outer,prior,[(k,n.ref) for k in ks],step)==arc.root
        mass+=len(ks)
        for k in ks:
            records.setdefault(k,[]).append(pos)
    update(0,names)
    for i in range(1,701):
        keys=(rng.sample(names,rng.choice((1,2,5,17))) if i%60<20 else
              [names[(i//60*13+i%7)%len(names)]])
        update(i,keys)
        by_level=inspect(arc,mass)
        assert sum(by_level.values())*3<=4*mass
        observations+=int(by_level[1]>0)
        for k in (keys[0],names[-1],w-1):
            path(arc,mass,k)
            lo,hi=rng.choice(((0,i+1),(i//3,i),(i,i)))
            expected=tuple(j for j in records.get(k,()) if lo<=j<hi)
            for latest in (False,True):
                proof=arc.open(k,lo,hi,latest)
                got=balanced.read(outer,arc.root,k,lo,hi,latest,proof)
                assert tuple(j for j,_ in got)==(expected[-1:] if latest else expected)
                checks+=1
    assert observations and arc.top.rank>0
    return mass,checks,observations


if __name__ == "__main__":
    print("bounded nested ranks and halving horizons",capacity_heights(),flush=True)
    print("input heads, verified windows, live repeat observations",stream(),flush=True)
