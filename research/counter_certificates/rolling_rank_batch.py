"""One rolling endpoint per disjoint ordinal run, with joint native point authentication and shared known subtrees."""

from bisect import bisect_left
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rank_envelope_batch import Windows
from single_successor_index import G0,global_step,ke
from successor_rank_layout import Shape,multi
from vindex_history import digest,uint


def ranges(n,requests):
    require(all(uint(a) and uint(b) and a<=b<=n for a,b in requests),'invalid original rank bounds')
    v=Windows(requests)
    return list(zip(v.starts,v.ends))


def build(index,queries,raw,*,optimized=False,omit=0):
    n=len(index.rows);spans=ranges(n,queries)
    covered=Windows([(max(0,a-1),b) for a,b in spans])
    keep={b-1 for a,b in spans}
    saved=index.optimized[1] if optimized else None
    native=index.global_tree.at(n)
    bits=bytearray()
    shape=Shape.make(n,optimized)
    def hidden(a,w):
        value=saved[a,w] if optimized else native.subroot(a,w)
        if not(w<=omit and covered.count(a,a+w)==w):bits.extend(value)
        return value
    observed=multi(shape,keep,hidden=hidden,selected=lambda i:index.global_chains[i+1])
    if keep:assert observed==(index.optimized[0] if optimized else index.global_tree.root())
    tuples=[(k,p) for a,b in spans for k,p,_ in index.rows[a:b]]
    bodies=[raw[p] for p in sorted({p for k,p in tuples})]
    seeds=b''.join(index.global_chains[a] for a,b in spans if a)
    return [b'SCruns01',omit,seeds,[[ke(k),p] for k,p in tuples],bodies,bytes(bits)]


def read(n,root,queries,packet,size,*,optimized=False):
    tag,omit,seeds,tuples,bodies,proof=packet
    require(tag==b'SCruns01' and uint(omit) and type(proof) is bytes,'wrong rolling point batch')
    spans=ranges(n,queries);covered=Windows([(max(0,a-1),b) for a,b in spans])
    require(len(tuples)==sum(b-a for a,b in spans),'wrong number of disclosed ranks')
    keys=[(int.from_bytes(k,'big'),p) for k,p in tuples if digest(k) and uint(p) and p<size]
    require(len(keys)==len(tuples) and all(k<q for k,q in zip(keys,keys[1:])),'unordered original rank tuples')
    ps=sorted({p for _,p in keys})
    require(len(ps)==len(bodies) and all(type(v) is bytes for v in bodies),'incomplete original records')
    raw=dict(zip(ps,bodies,strict=True));leaves={p:TreeHash.leaf(v) for p,v in raw.items()}
    initial=Reader(seeds);at=0;known={};ends={};selected={}
    for a,b in spans:
        value=initial.take(32) if a else G0
        if a:known[a-1]=value
        for i in range(a,b):
            k,p=keys[at];at+=1
            value=global_step(value,k,p,leaves[p]);known[i]=value
            selected[i]=(k,p,raw[p])
        ends[b-1]=value
    initial.done()
    shape=Shape.make(n,optimized);r=Reader(proof)
    def hidden(a,w):
        return shape.fold(known,a,w) if w<=omit and covered.count(a,a+w)==w else r.take(32)
    actual=multi(shape,ends,hidden=hidden,selected=ends.__getitem__);r.done()
    require(not ends or root==actual,'different authenticated multi-interval rank source')
    return tuple(tuple(selected[i] for i in range(a,b)) for a,b in queries)


def trials():
    from itertools import combinations
    from single_successor_index import Index
    checked=0
    for n in range(1,10):
        raw=[bytes([i]) for i in range(n)]
        rows=[(2,i,TreeHash.leaf(raw[i])) for i in range(n)];s=Index(rows)
        for mask in range(1<<n):
            qs=[(i,i+1) for i in range(n) if mask>>i&1]
            if qs:qs+=[qs[0]]
            for opt in (False,True):
                root=s.optimized[0] if opt else s.global_tree.root()
                for lim in (0,1,n):
                    p=build(s,qs,raw,optimized=opt,omit=lim)
                    assert read(n,root,qs,p,n,optimized=opt)==tuple(((2,i,raw[i]),) for i,_ in qs)
                    if qs:
                        try:read(n,bytes(32),qs,p,n,optimized=opt)
                        except ValueError:pass
                        else:raise AssertionError('unrelated rank root accepted')
                    checked+=1
    return checked


if __name__=='__main__':print(trials(),'overlapping and disjoint rank query families verified')
