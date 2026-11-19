"""Exhaust packed decisions and compare shared cuts to current full cell tables at every prefix."""

from dataclasses import replace
from hashlib import sha256
from itertools import product
from random import Random

import compact_packet_directory as comp
import packet_directory as pd
import packet_filters
import packet_priority as pr
import packet_runs as runs
from check_vindex_history import rejected


def decisions():
    total=0
    arity,g=4,4
    for amounts in product(range(7),repeat=arity):
        old={s:pd.Cell(runs.Queue(v%g,runs.NIL),pd.NO_TARGET,tuple(bytes(32) for _ in range(v//g)))
             for s,v in enumerate(amounts)}
        packed=sum((v//g)<<(s*pr.stride(arity)) for s,v in enumerate(amounts))
        for counts in ((0,1,3,0),(1,1,1,1),(4,0,0,0),(1,0,0,0)):
            fragments=[(s,[None]*n) for s,n in enumerate(counts) if n]
            ready=[(v+n)//g for v,n in zip(amounts,counts)]
            peak=max(ready)
            fresh=[(amounts[s]%g,s) for s in range(arity) if amounts[s]<g and ready[s]==1]
            choice=None if not peak else min(fresh)[1] if peak==1 and fresh else ready.index(peak)
            computed,new=pr.decide(arity,g,packed,old,fragments)
            assert computed==choice and pr.decide(arity,g,packed,old,fragments,choice)[1]==new
            if choice is not None:
                ready[choice]-=1
                rejected(pr.decide,arity,g,packed,old,fragments,None)
            assert all(pr.count_at(new,s,arity)==v for s,v in enumerate(ready))
            total+=1
    return total


def check(filter_spec):
    p=pd.Profile(64,4,runs.Geometry.make((2,8)),True,True,True,True,filter_spec,True)
    store=comp.Archive(p)
    rng=Random(4117)
    history=[]
    checked=partial=hidden=0
    for _ in range(160):
        rows=[]
        for _ in range(rng.randrange(1,17)):
            i=len(history)
            key=rng.choice([0,1,rng.randrange(64),rng.getrandbits(64)])
            v=runs.Row(key,i,sha256(i.to_bytes(4,"big")).digest())
            rows.append(v)
            history.append(v)
        before=store.state
        order,call=store.add_block(rows)
        assert comp.update_block(p,before,rows,order,call)==store.state
        walk=call
        while type(walk.body) is pr.Batch:
            body=walk.body
            partial+=len(body.old)
            hidden+=len(body.siblings)
            if walk is call and body.siblings:
                rejected(comp.update_block,p,before,rows,order,replace(call,body=replace(body,siblings=())))
            if walk is call and body.chosen is not None:
                rejected(comp.update_block,p,before,rows,order,replace(call,body=replace(body,chosen=None)))
            if not body.child: break
            walk=body.child
        for at,node in store.pages.items():
            header,_=pd.page(node.snapshot(),p.arity(at[0]),p.geometry.limit,priority=True)
            assert header==node.header
        for key in (0,1,12,rows[-1].key,rng.getrandbits(64)):
            lo,hi=len(history)//3,len(history)
            for latest in (False,True):
                got=comp.read(p,store.state,len(history),key,lo,hi,latest,store.open(key,lo,hi,latest))
                expected=tuple(v for v in history if v.key==key and lo<=v.position<hi)
                assert got==(expected[-1:] if latest else expected)
                checked+=1
    return dict(rows=len(history),queries=checked,opened_cells=partial,opaque_boundary_hashes=hidden)


if __name__=="__main__":
    print("packed choices",decisions())
    print(check(None))
    print(check(packet_filters.reference()))
