"""Exhaust direct cache placements, then generate actual companion openings at their exact hash limit."""

import argparse
from collections import defaultdict
from dataclasses import replace
import json
from pathlib import Path
from random import Random

from check_vindex_ct_signed import corpus
from ct_cold_disclosure import TreeHash, visit
from ct_range_cache import StaticPostingCache, minimum_plan
from ct_semantic_epoch import CountedSource, read_counted, verify_aggregate
from ct_semantic_index import SourceIndex, bound_leaf, direct_opening
from rank_page_cover import Directory, split_size
from rfc_catalog_query import consistency_path


def oracle(n,leaf,free_peaks):
    ids,children=[],[]
    def tree(s,k):
        pair=None
        if k>1:
            z=split_size(k)
            pair=tree(s,z),tree(s+z,k-z)
        i=len(ids)
        ids.append((s,k));children.append(pair)
        return i
    tree(0,n)
    free=set()
    if free_peaks:
        s=0
        for h in reversed(range(n.bit_length())):
            if n & (1<<h):
                free.add((s,1<<h));s+=1<<h
    choices=[i for i,item in enumerate(ids[:-1]) if item not in free and (leaf or item[1]>1)]
    index={item:i for i,item in enumerate(ids)}
    windows=[]
    for r in range(1,n+1):
        for l in range(r):
            nodes=[]
            visit(n,[(l,r)],lambda s,k:nodes.append(index[s,k]),lambda _:None,lambda a,b:None)
            windows.append((r-l,nodes))
    best={}
    for mask in range(1<<len(choices)):
        cost=[leaf]*len(ids)
        stored={choices[i] for i in range(len(choices)) if mask & 1<<i}
        for i,item in enumerate(ids):
            if item in free or i in stored:
                cost[i]=0
            elif children[i]:
                a,b=children[i]
                cost[i]=1+cost[a]+cost[b]
        excess=[-100]*4
        for length,nodes in windows:
            total=sum(cost[i] for i in nodes)
            for a in range(4):
                excess[a]=max(excess[a],total-a*length)
        for a,required in enumerate(excess):
            for b in range(max(0,required),6):
                k=(a,b)
                best[k]=min(best.get(k,1<<30),len(stored))
    return best


def exact():
    count=0
    for n in range(1,8):
        for leaf in (0,1):
            for front in (False,True):
                brute=oracle(n,leaf,front)
                for (a,b),opt in brute.items():
                    assert minimum_plan(n,a,b,leaf_cost=leaf,frontier_free=front).words==opt
                    count+=1
    return count


def route_costs(n, retained):
    # Independent exhaustive scan for uniform power-of-two stride comparison.
    def price(start,size):
        if (start,size) in retained:return 0
        if size==1:return 1
        split=split_size(size)
        return 1+price(start,split)+price(start+split,size-split)
    gaps=defaultdict(int)
    for r in range(1,n+1):
        for l in range(r):
            costs=[]
            visit(n,[(l,r)],lambda s,w:costs.append(price(s,w)),lambda _:None,lambda a,b:None)
            gaps[r-l]=max(gaps[r-l],sum(costs))
    return gaps


def checks():
    rng=Random(493)
    comparisons=[]
    for n,a,b in ((16,0,4),(32,1,4),(64,1,8),(128,1,8),(127,2,5),(1024,1,4)):
        values=[TreeHash.leaf(i.to_bytes(4,'big')) for i in range(n)]
        reference=Directory(TreeHash,True)
        for v in values:reference.append_leaf(v)
        cut=reference.at(n)
        plan=minimum_plan(n,a,b,frontier_free=True)
        cache=StaticPostingCache(n,plan,values.__getitem__)
        assert cache.root==cut.root
        for i in range(600):
            l=rng.randrange(n);r=rng.randint(l+1,n)
            answer=[]
            visit(n,[(l,r)],lambda s,w:answer.append(cut.subroot(s,w)),lambda _:None,lambda x,y:None)
            assert tuple(answer)==cache.hidden(l,r) and cache.fresh<=a*(r-l)+b
        row=dict(count=n,a=a,b=b,minimum=plan.words)
        if n<=128 and n & (n-1)==0:
            costs=[]
            for power in range(n.bit_length()+1):
                stride=1<<power
                held={(s,1<<h) for h in range(power,n.bit_length()-1) for s in range(0,n,1<<h)}
                if all(f<=a*u+b for u,f in route_costs(n,held).items()):
                    costs.append(len(held))
            assert costs and min(costs)>=plan.words
            row['minimum_uniform_stride']=min(costs)
        comparisons.append(row)
    return comparisons


def real(args):
    r,labels=corpus(args.golden)
    r=r[:1]*2+r+r[:1];labels=labels[:1]*2+labels+labels[:1]
    index=SourceIndex(r,[[s.encode() for s in names] for names in labels])
    source=CountedSource(index)
    state=verify_aggregate(args.host,args.chain_id,args.receipt)
    assert (state.counted,state.raw)==(source.map.root,index.raw.root())
    k=labels[0][0].encode();positions=index.positions[k]
    a,b=1,4
    shape=minimum_plan(len(positions),a,b,frontier_free=True)
    cache=StaticPostingCache(len(positions),shape,lambda i:bound_leaf(positions[i],index.hashes[positions[i]]))
    assert cache.root==index.trees[k][1].root()
    checks=0
    for pin in range(len(r)+1):
        for low in range(pin+1):
            for latest in (True,False):
                base=source.query(k,low,pin,latest)
                cache.fresh=0
                opening,l,rr=direct_opening(positions,cache.subroot,low,pin,latest)
                assert opening==base.payload.opening and cache.fresh<=a*(rr-l)+b
                proof=replace(base,payload=replace(base.payload,opening=opening))
                got=read_counted(state,pin,index.raw.at(pin).root,k,low,pin,latest,proof,
                                 consistency_path(index.raw.at(len(r)),pin))
                expected=tuple((p,r[p]) for p in positions if low<=p<pin)
                assert got==(expected[-1:] if latest else expected)
                checks+=1
    return dict(certified_windows=checks,positions=len(positions),extra_digests=shape.words)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('host','receipt','golden'):
        p.add_argument('--'+field,type=Path)
    p.add_argument('--chain-id')
    args=p.parse_args()
    result=dict(exhaustive_optima=exact(),placements=checks())
    if args.receipt:result['real']=real(args)
    print(json.dumps(result,sort_keys=True))
