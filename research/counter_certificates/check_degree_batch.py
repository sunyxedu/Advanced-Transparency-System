"""Check one secondary transition per source packet and the cost of a single full-fanout rollover."""

from dataclasses import replace
from hashlib import shake_256
from random import Random

import balanced_history as balanced
from check_degree_generations import inspect
from check_repeat_directory import atom
from check_vindex_history import rejected
import repeat_directory as repeat


def names(n):
    return sorted(int.from_bytes(shake_256(b"degree-packet"+i.to_bytes(4,"big")).digest(256),"big") for i in range(n))


def subsequence():
    p=repeat.degree_profile(2048,6,30,batch_repeats=True)
    local=p.new_buffer(Random(83),64)
    keys=names(40)
    assert len(set(p.layout.tag(k) for k in keys))==len(keys)
    state=p.empty_buffer
    first=[(k,atom(0)) for k in keys[::2]]
    w=local.advance(first)
    state=p.advance_buffer(state,[(k,n.ref) for k,n in first],w)
    before=state
    packet=[(k,atom(1)) for k in keys[6:26]]
    existing=set(k for k,_ in first)
    refs=[(k,n.ref) for k,n in packet]
    routed=[(k,n) for k,n in refs if k in existing]
    w=local.advance(packet)
    assert isinstance(w,repeat.Batch) and len(routed)==10 and w.directory is not None
    state=p.advance_buffer(before,refs,w)
    assert state==local.state and state.directory==balanced.verify(p.child,before.directory,routed,w.directory)
    rejected(p.advance_buffer,before,refs,replace(w,directory=None))
    rejected(p.advance_buffer,before,list(reversed(refs)),w)
    for k in keys:
        opening,nodes=local.lookup(k)
        assert p.lookup_buffer(state,k,opening)==tuple(n.ref for n in nodes)
    return len(w.increments),len(routed)


def root_rollover(size):
    p=repeat.degree_profile(2048,6,30,batch_repeats=True)
    arc=balanced.Archive(p,Random(537))
    keys=names(size*16)
    n=atom(0)
    old=arc.root
    transition=arc.add([(k,n) for k in keys])
    assert balanced.verify(p,old,[(k,n.ref) for k in keys],transition)==arc.root
    assert arc.top.rank==1 and len(arc.top.children)==size
    for j in range(1,size+1):
        row=atom(j)
        old=arc.root
        transition=arc.add([(keys[0],row)])
        assert balanced.verify(p,old,[(keys[0],row.ref)],transition)==arc.root
    assert type(transition.change) is repeat.Closing and len(transition.edges)==size and len(transition.calls)==1
    inspect(arc,len(keys)+size)
    got=balanced.read(p,arc.root,keys[0],0,size+1,False,arc.open(keys[0],0,size+1,False))
    assert tuple(pos for pos,_ in got)==tuple(range(size+1))
    return len(keys),len(transition.edges)


def weighted_ranks(arc):
    todo=[arc]
    totals=[]
    while todo:
        current=todo.pop()
        leaves=weight=0
        nodes=[current.top]
        while nodes:
            node=nodes.pop()
            if not node.rank:
                leaves+=1
                continue
            weight+=len(node.children)*node.rank
            nodes.extend(n for _,n in node.children)
            if isinstance(node.local,repeat.Archive) and node.local.repeat:
                todo.append(node.local.repeat)
        assert weight<=4*leaves
        totals.append((weight,leaves))
    return totals


def growth():
    rng=Random(196)
    p=repeat.degree_profile(1024,4,30,batch_repeats=True)
    arc=balanced.Archive(p,rng)
    data=names(340)
    data=[d >> 1024 for d in data]+list(range(10))
    records={}
    mass=0
    for i in range(270):
        ks=rng.sample(data,rng.choice((1,1,2,7,15,37)))
        n=atom(i)
        old=arc.root
        change=arc.add([(k,n) for k in ks])
        assert balanced.verify(p,old,[(k,n.ref) for k in ks],change)==arc.root
        for k in ks:
            records.setdefault(k,[]).append(i)
        mass+=len(ks)
        inspect(arc,mass)
        weighted_ranks(arc)
        for k in (ks[0],data[-1]):
            lo,hi=rng.choice(((0,i+1),(i//2,i),(i,i)))
            for latest in (False,True):
                proof=arc.open(k,lo,hi,latest)
                got=balanced.read(p,arc.root,k,lo,hi,latest,proof)
                truth=tuple(j for j in records.get(k,()) if lo<=j<hi)
                assert tuple(j for j,_ in got)==(truth[-1:] if latest else truth)
    assert arc.top.rank>=2
    return mass,arc.top.rank


if __name__=="__main__":
    print("single secondary packet",subsequence())
    print("different keys and edge descriptors at a one-key rollover",[root_rollover(s) for s in (8,16,32,64)])
    print("growth, closures and weighted old ranks",growth())
