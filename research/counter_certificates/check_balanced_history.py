"""Rebuild every transition and verify original-window lookups across balanced splits and key widths."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import balanced_history as bh
from check_vindex_history import rejected
import checkpoint_buffer as buf
import nested_postings as hist


def shape(p,top):
    pages=leaves=occupied=promoted=0
    stack=[(top,0,p.limit,True)]
    while stack:
        node,lo,hi,root=stack.pop()
        if node.rank==0:
            data=node.store
            assert all(lo<=k<hi for k in data.ends)
            assert all(lo<=k<hi for part in data.fragments for k,_ in part)
            assert root or len(data.ends)>=p.bucket.capacity//2
            assert len(data.ends)<=p.bucket.capacity and data.state.tail.size<p.bucket.capacity
            leaves+=1
            occupied+=len(data.ends)
        else:
            assert (2 if root else p.arity//2)<=len(node.children)<=p.arity
            assert all(child.rank+1==node.rank for _,child in node.children)
            assert node.lows[0]==lo and all(a<b for a,b in zip(node.lows,node.lows[1:])) and node.lows[-1]<hi
            assert buf.count(node.local.state)<p.layout.capacity
            promoted+=type(node.local.state) is not buf.Literal
            pages+=1
            for i,(_,child) in enumerate(node.children):
                a,b=bh.bounds(node.children,i,hi)
                stack.append((child,a,b,False))
    return pages,leaves,occupied,promoted


def exercise(width,g,t,seed):
    rng=Random(seed)
    p=bh.Profile(width,2,g,t,16)
    model=bh.Archive(p,Random(seed+1))
    # The same balanced search contract applies to consecutive huge keys and sparse random routes.
    head=(1 << (width-1))+123456
    keys=sorted({head+i for i in range(151)}|{rng.getrandbits(width) for _ in range(101)})
    records={}
    at=0
    transitions=queries=promoted=0
    current=bh.EMPTY
    for epoch in range(160):
        count=rng.choice((1,1,2,5,17,61))
        groups={}
        for pos in range(at,at+count):
            leaf=sha256(pos.to_bytes(8,"big")).digest()
            chosen=set(rng.choices(keys if epoch%4 else keys[:12],k=rng.randrange(5)))
            for k in chosen:
                records.setdefault(k,[]).append((pos,leaf))
                groups.setdefault(k,hist.Group()).append(hist.Node.single(pos,leaf))
        after=at+count
        rows=[(k,g.root()) for k,g in groups.items()]
        proof=model.add(rows)
        refs=[(k,n.ref) for k,n in rows]
        assert bh.verify(p,current,refs,proof)==model.root
        if rows:
            rejected(bh.verify,p,bytes(32),refs,proof)
            if type(proof) is bh.PageStep:
                rejected(bh.verify,p,current,refs,replace(proof,rank=proof.rank+1))
        current=model.root
        transitions+=1
        promoted+=shape(p,model.top)[3]
        for k in (keys[epoch%len(keys)],rng.choice(keys),rng.randrange(1024),p.limit-1):
            for low,high in ((0,after),(rng.randrange(after+1),after),(at//3,at),(after,after)):
                truth=tuple(x for x in records.get(k,()) if low<=x[0]<high)
                for latest in (False,True):
                    query=model.open(k,low,high,latest)
                    assert bh.read(p,current,k,low,high,latest,query)==(truth[-1:] if latest else truth)
                    if query.pages and queries%67==0:
                        f=query.pages[0]
                        bad=replace(query,pages=(replace(f,low=k+1),*query.pages[1:]))
                        rejected(bh.read,p,current,k,low,high,latest,bad)
                        rejected(bh.read,p,current,k,low,high,latest,replace(query,pages=query.pages[1:]))
                    queries+=1
        at=after
    assert model.top.rank>=2
    return dict(width=width,records=at,transitions=transitions,queries=queries,height=model.top.rank,promoted_observations=promoted)


if __name__=="__main__":
    for width,g,t in ((64,4,9),(256,8,19),(512,8,35),(2048,16,80)):
        print(exercise(width,g,t,211+g),flush=True)
