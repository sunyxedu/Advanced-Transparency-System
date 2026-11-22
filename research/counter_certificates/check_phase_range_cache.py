"""Cold selective digest reads from the phase-final order, including a targeted sparse induced comb."""

from itertools import combinations
import json
from math import log2
from random import Random
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from pascal_packed_archive_evidence import geometry
from phase_range_cache import Master,Retrospective
from phase_range_cache_receiver import Cache,export
from snapshot_hash_archive import read


def data(order,cuts):
    raw=[b'original local cache record '+p.to_bytes(8,'big') for p in range(len(order))]
    rows=[(k,p,TreeHash.leaf(raw[p])) for p,k in enumerate(order)]
    return raw,[rows[a:b] for a,b in zip([0,*cuts[:-1]],cuts,strict=True)]


def make_comb(n,initial,capped=False):
    master=Master([SimpleNamespace(first=i) for i in range(n)],8)
    candidates=[]
    def inspect(r):
        if r is None:
            return 0,[]
        if r.hi==r.lo+1:
            return 0,[r.lo]
        a,x=inspect(r.zero)
        b,y=inspect(r.one)
        if not x or not y:
            return (a,x) if x else (b,y)
        path=([*x,y[0]] if a>=b else [x[0],*y])
        if n//5<=r.hi-r.lo<=n//2:
            candidates.append((max(a,b)+1,r,path))
        return max(a,b)+1,path
    inspect(master.root)
    height,r,path=max(candidates,key=lambda v:v[0])
    cap=1<<(min(r.a,r.b)//3)
    if capped:
        path=path[:cap]
        height=len(path)-1
    outside=[i for i in range(n) if not r.lo<=i<r.hi]
    start=[*path,*outside[:initial-len(path)]]
    missing=sorted(set(range(n))-set(start),key=lambda i:int(f'{i:0{n.bit_length()}b}'[::-1],2))
    return start+missing,dict(pure_subtree_leaves=len(path),pure_subtree_height=height,fallback_cap=cap,
                              reserved_interval=[r.lo,r.hi])


def local_stats(root):
    worst=(0,0,0)
    def visit(n):
        nonlocal worst
        if n.left is None:
            return 0
        depth=1+max(visit(n.left),visit(n.right))
        worst=max(worst,(depth/log2(n.count+1),depth,n.count))
        return depth
    if root:
        visit(root)
    return worst


def trial(archive,cache,raw,i,selections):
    head=archive.heads[i]
    _,ranks,_=cache.phases[head.count.bit_length()]
    worst=0
    for xs in selections:
        selected=[ranks.select(head.size,x) for x in xs]
        q=[(k,p,p+1,False) for k,p in selected]
        proof,fresh=cache.opening(i,selected,raw)
        expected=tuple(((p,raw[p]),) for _,p in selected)
        assert read(head,q,proof)==expected
        assert proof==archive.snapshot(i).prove(q,raw,positive_only=True)
        worst=max(worst,fresh)
    return worst


def compare(order,cuts,exhaustive=False):
    raw,frames=data(order,cuts)
    rng=Random(1987)
    results=[]
    for stride,barrier,top in ((1,24,True),(2,12,True),(4,14,True),(6,5,False)):
        wire,ref=export(cuts,frames,stride,barrier,save_top=top,cutoff=8)
        cache=Cache(wire)
        tests=worst=0
        for i,head in enumerate(ref.heads[1:],1):
            if exhaustive:
                selected=[x for k in range(1,min(3,head.count)+1) for x in combinations(range(head.count),k)]
            else:
                selected=[rng.sample(range(head.count),min(k,head.count)) for _ in range(5) for k in (1,3,8)]
                selected.extend(([0],[head.count-1]))
            worst=max(worst,trial(ref,cache,raw,i,selected))
            tests+=len(selected)
        assert stride!=1 or worst==0
        saved_fallback=sum(len(v) for v in cache.saved.values() if isinstance(v,list))
        dense=sum(type(v) is bytes for v in cache.saved.values())
        results.append(dict(stride=stride,barrier=barrier,save_top=top,
                            selected_native_digest_entries=dense+saved_fallback,
                            dense=dense,fallback=saved_fallback,stored_bytes=len(wire),
                            verified_queries=tests,maximum_observed_cold_joins=worst))
    for h,work in zip(ref.heads[1:],ref.work,strict=True):
        assert geometry(h.page)['worst_interval_hidden']<=work['phase_height']
    return dict(final=len(order),releases=cuts,
                summed_migrations=sum(w['migrated_rows'] for w in ref.work),
                all_fallback_joins=sum(w['fallback_joins'] for w in ref.work),
                all_dense_joins=sum(w['dense_joins'] for w in ref.work),
                first_hybrid_worst_local_ratio=local_stats(ref.heads[1].page),caches=results)


def malformed():
    rows=[f'original:{p}'.encode() for p in range(16)]
    frames=[[],[(r,p,TreeHash.leaf(rows[p])) for p in range(2,15) for r in (p%5,19)],[]]
    wire,ref=export([2,15,16],frames,1,100,cutoff=8)
    c=Cache(wire)
    keys=[(19,5)]
    q=[(19,5,6,False)]
    pkt,_=c.opening(3,keys,rows)
    expected=(((5,rows[5]),),)
    assert read(ref.heads[3],q,pkt)==expected and ref.heads[2].digest==ref.heads[3].digest
    assert not ref.heads[1].count
    candidates={t[2] for t in pkt[1] if isinstance(t,list) and t[0]==0 and t[1]>1}
    table=caps.decode(wire)
    changed=0
    def alter(h):
        nonlocal changed
        if h in candidates:
            changed+=1
            return bytes([h[0]^1])+h[1:]
        return h
    for item in table[-1]:
        val=item[-1]
        item[-1]=[alter(v) for v in val] if isinstance(val,list) else alter(val)
    assert changed
    corrupted=Cache(caps.encode(table))
    packet,_=corrupted.opening(3,keys,rows)
    try:
        read(ref.heads[3],q,packet)
    except ValueError:
        return dict(corrupted_words=changed,rejected=True,repeated_keys_and_empty_cuts=True)
    raise AssertionError('untrusted cache changed an opaque original subtree without changing the verified root')


def horizon():
    old=[(100+10*i,i,TreeHash.leaf(str(i).encode())) for i in range(6)]
    h=TreeHash.leaf(b'6')
    roots=[]
    for seventh in (0,1000):
        tables=Retrospective([6,7],[old,[(seventh,6,h)]],cutoff=8)
        roots.append(tables.heads[1].digest.hex())
    assert roots[0]!=roots[1]
    return dict(identical_original_prefix=6,alternative_seventh_routes=[0,1000],old_derived_roots=roots)


def main():
    order=[14,5,2,3,9,8,1,6,13,7,4,10,11,12]
    small=compare(order,[1,4,7,8,10,12,14],True)
    n=2047
    initial=1024
    source,comb=make_comb(n,initial)
    cuts=sorted({initial,n,*range(initial+64,n,64)})
    large=compare(source,cuts)
    def height(v):
        return 0 if v.left is None else 1+max(height(v.left),height(v.right))
    def checked(order,stat):
        _,frames=data(order,[initial,n])
        ref=Retrospective([initial,n],frames,cutoff=8)
        left,right=stat['reserved_interval']
        node=ref.heads[1].page
        while node.left is not None and (node.first[0]<left or node.last[0]>=right):
            node=node.left if left<=node.left.last[0] else node.right
        assert left<=node.first[0]<=node.last[0]<right and node.count==stat['pure_subtree_leaves']
        stat['hybrid_subtree_height']=height(node)
        return stat
    full=checked(source,comb)
    short=checked(*make_comb(n,initial,True))
    assert short['hybrid_subtree_height']<short['pure_subtree_height']
    return dict(exhaustive=small,adversarial=large,comb=full,activated_fallback_example=short,
                corrupt_cache=malformed(),lookahead=horizon())


if __name__=='__main__':
    print(json.dumps(main(),sort_keys=True))
