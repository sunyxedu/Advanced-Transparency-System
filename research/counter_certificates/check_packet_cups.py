"""Check the greedy trace on adversarial bursts, FIFO displacement, and historical multi-run reads."""

from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from itertools import combinations_with_replacement
from random import Random

import compact_packet_directory as comp
import packet_cups as cups
import packet_directory as pd
from check_packet_burst import tree_size
from check_vindex_history import rejected
from packet_runs import Geometry,Row


def all_allocations(b,g):
    for s in combinations_with_replacement(range(b),g):
        yield tuple(s.count(i) for i in range(b))


def cup_states(b,g):
    pours = tuple(all_allocations(b,g))
    seen = {tuple([0]*b)}
    frontier = list(seen)
    bounds = [1+sum((Fraction(1,j) for j in range(k+1,b+1)),Fraction()) for k in range(1,b+1)]
    while frontier:
        state = frontier.pop()
        for inc in pours:
            loads = [u+v for u,v in zip(state,inc)]
            i = max(range(b),key=loads.__getitem__)
            if loads[i] >= g:
                loads[i] -= g
            loads = tuple(sorted(loads,reverse=True))
            if loads not in seen:
                for k,bound in enumerate(bounds,1):
                    assert sum(loads[:k])<=g*k*bound
                seen.add(loads)
                frontier.append(loads)
    return len(seen),max(s[0] for s in seen)


def check(height,bits,bases,n):
    p = pd.Profile(height,bits,Geometry.make(bases),True)
    eager = comp.Archive(replace(p,greedy=False))
    greedy = comp.Archive(p)
    g = p.geometry.limit
    rng = Random(1391+height)
    rows = []
    checked = peak = other_peak = max_frozen = 0
    for i in range(n):
        if i < min(1 << height,128)*g or i%3:
            key = int(format(i % (1 << height),f"0{height}b")[::-1],2)
        else:
            key = rng.randrange(1 << height)
        row = Row(key,i,sha256(i.to_bytes(8,"big")).digest())
        rows.append(row)
        old = greedy.state
        hint = greedy.add(row)
        assert comp.update(p,old,row,hint)==greedy.state
        other = eager.add(row)
        other_peak = max(other_peak,tree_size(other.batch))
        nodes,call = 0,hint.batch
        while call is not None:
            nodes += 1
            if type(call.body) is pd.Terminal:
                break
            assert type(call.body) is cups.Batch
            if call.body.child is not None and nodes==1:
                rejected(comp.update,p,old,row,replace(hint,batch=replace(call,body=replace(call.body,child=None))))
            call = call.body.child
        assert nodes <= p.depth+1
        peak = max(peak,nodes)
        pending = greedy.incoming.state.size
        for page in greedy.pages.values():
            slots = dict(page.snapshot())
            mass = sum(c.queue.size+len(c.ready)*g for c in slots.values())
            pending += mass
            max_frozen = max(max_frozen,max(len(c.ready) for c in slots.values()))
            assert mass%g==0 and len(slots)>=2
        assert pending+sum(len(s.positions) for s in greedy.postings.values())==i+1
        assert len(greedy.pages)+len(greedy.postings) <= max(0,2*((i+1)//g)-1)
        if i<32 or i%11==0 or i==n-1:
            for q in {key,0,1,rng.randrange(1 << height)}:
                for lo,hi in ((0,i+1),(i//3,i//2)):
                    for last in (False,True):
                        ev = greedy.open(q,lo,hi,last)
                        actual = comp.read(p,greedy.state,i+1,q,lo,hi,last,ev)
                        expected = tuple(v for v in rows if v.key==q and lo<=v.position<hi)
                        assert actual == (expected[-1:] if last else expected)
                        checked += 1
    return dict(rows=n,queries=checked,greedy_peak=peak,eager_peak=other_peak,max_fifo=max_frozen,
                pages=len(greedy.pages),finalized_keys=len(greedy.postings))


def multiple_frozen():
    b,g = 16,64
    p = pd.Profile(4,4,Geometry.make((4,16)),True)
    store,live,loads,rows = comp.Archive(p),list(range(b)),[0]*b,[]
    maximum = 0
    while live:
        n = len(live)
        for i,slot in enumerate(live):
            share = g//n + int(i<g%n)
            loads[slot] += share
            for _ in range(share):
                pos = len(rows)
                row = Row(slot,pos,sha256(pos.to_bytes(4,"big")).digest())
                old = store.state
                hint = store.add(row)
                assert comp.update(p,old,row,hint)==store.state
                rows.append(row)
        chosen = max(range(b),key=loads.__getitem__)
        if loads[chosen]>=g:
            loads[chosen] -= g
        live.remove(chosen if chosen in live else live[0])
        key = max(range(b),key=loads.__getitem__)
        node = store.pages[0,0]
        ready = node.ready.get(key,())
        assert len(ready)*g+node.queues[key].state.size==loads[key]
        if len(ready)>1:
            ev = store.open(key,0,len(rows),False)
            answer = comp.read(p,store.state,len(rows),key,0,len(rows),False,ev)
            assert answer==tuple(v for v in rows if v.key==key)
            first = ev.levels[0]
            wrong = replace(first,page=replace(first.page,pending=first.page.pending[1:]))
            rejected(comp.read,p,store.state,len(rows),key,0,len(rows),False,
                     replace(ev,levels=(wrong,*ev.levels[1:])))
        maximum = max(maximum,len(ready))
    assert maximum>=2
    return maximum


if __name__=="__main__":
    for b,g in ((2,4),(3,3),(4,4)):
        print("cups, packet, reachable symmetric states and worst remaining load",b,g,cup_states(b,g))
    for cfg in ((6,1,(2,2),256),(9,3,(2,2,2),1100)):
        print(check(*cfg))
    print("simultaneously frozen packets on a queried branch",multiple_frozen())
