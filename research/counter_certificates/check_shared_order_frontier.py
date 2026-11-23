"""Check two rank families, completeness of guarded outputs and mandatory suffixes of shared native proof DAGs."""

from functools import cache
from itertools import combinations
import json
from pathlib import Path
from random import Random

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from shared_order_frontier import Archive,read
from subset_convolution_layout import optimize


OUT=Path("tmp/shared-order-frontier-2026-11-23")


def basins(n,nodes):
    count=n+len(nodes);parents=[[] for _ in range(count)]
    for v,(a,b) in enumerate(nodes,n):
        parents[a].append(v);parents[b].append(v)
    assert all(parents[i] for i in range(count-1))
    roots=[i for i in range(count) if len(parents[i])!=1]
    trees=[];owners=[]
    for root in roots:
        def visit(v):
            if v<n:
                return v
            kids=[visit(c) for c in nodes[v-n] if len(parents[c])==1]
            kids=[k for k in kids if k is not None]
            if not kids:return None
            return kids[0] if len(kids)==1 else tuple(kids)
        t=visit(root)
        if t is not None:
            trees.append(t)
    def leaves(t):
        if type(t) is int:return {t}
        a,b=map(leaves,t);assert not a&b;return a|b
    for t in trees:owners.extend(leaves(t))
    assert sorted(owners)==list(range(n)) and len(trees)<=len(nodes)-n+2
    return trees


def local(tree,q):
    if type(tree) is int:return int(tree in q),0,0
    left=local(tree[0],q);right=local(tree[1],q)
    k=left[0]+right[0]
    return k,left[1]+right[1]+int(bool(k)),left[2]+right[2]+int(bool(left[0])!=bool(right[0]))


def dag_cost(n,nodes,q):
    top=n+len(nodes)-1
    best_hash=best_words=1<<30
    for mask in range(1<<(len(nodes)-1)):
        allowed=mask|1<<(len(nodes)-1)
        stack=[top];found=set();open_set=set();witness=set()
        while stack:
            v=stack.pop()
            if v in open_set:
                continue
            if v<n and v in q:
                found.add(v)
            elif v>=n and allowed>>(v-n)&1:
                open_set.add(v)
                stack.extend(nodes[v-n])
            else:
                witness.add(v)
        if q<=found:
            best_hash=min(best_hash,len(open_set))
            best_words=min(best_words,len(witness))
    return best_hash,best_words


def exhaustive_dags():
    rng=Random(4436)
    tested=0
    for n in range(2,7):
        for rep in range(10):
            active=list(range(n));nodes=[]
            while len(active)>1:
                a,b=rng.sample(active,2);active.remove(a);active.remove(b)
                active.append(n+len(nodes));nodes.append((a,b))
            top=active[0]
            for _ in range(rep%3):
                # A new alternate entry to any earlier term, which can itself have many leaves.
                child=rng.randrange(top)
                nodes.append((top,child));top=n+len(nodes)-1
            trees=basins(n,nodes)
            for k in range(1,n+1):
                for request in combinations(range(n),k):
                    q=set(request);work,words=dag_cost(n,nodes,q)
                    bounds=[local(t,q) for t in trees]
                    assert work>=sum(v[1] for v in bounds) and words>=sum(v[2] for v in bounds)
                    tested+=1
    return tested


def finite():
    rng=Random(39021)
    counts=0
    for n in range(1,35):
        raw=[i.to_bytes(4,"big") for i in range(n)]
        events=[(i,k,TreeHash.leaf(r)) for i,r in enumerate(raw) for k in sorted(set(rng.randrange(7) for _ in range(3)))]
        for mode in ("morton","chronological","keyed"):
            a=Archive(events,mode)
            for _ in range(10):
                lo,hi=sorted(rng.choices(range(n+1),k=2));k=rng.randrange(9);last=bool(rng.randrange(2))
                l,r=sorted(rng.choices(range(len(events)+1),k=2))
                qs=[(1,k,lo,hi,last),(0,l,r)]
                wire=a.prove(qs,raw);answers,_=read(a.root,qs,wire)
                want=[(pos,raw[pos]) for pos,key,h in events if key==k and lo<=pos<hi]
                assert answers==((tuple(want[-1:]) if last else tuple(want)),tuple((p,raw[p]) for p,key,h in events[l:r]))
                counts+=1
    # The exact best fixed binary layout for the summed native work, independent of either rank order.
    tiny=[]
    for g,k in ((4,2),(5,2),(4,3)):
        buckets=list(range(g))*k;rng.shuffle(buckets)
        activity={i:(1<<(i//k))|(1<<(g+b)) for i,b in enumerate(buckets)}
        fit=optimize(activity,[1]*(2*g))
        costs=[local(fit.shape,{i for i in activity if activity[i]>>j&1}) for j in range(2*g)]
        assert sum(z[1] for z in costs)==fit.joins
        tiny.append(dict(n=g*k,k=k,minimum_mean_hashes=fit.joins/(2*g),minimum_mean_siblings=fit.siblings/(2*g)))
    return dict(guarded_sessions=counts,dag_query_oracles=exhaustive_dags(),optimal_small=tiny)


def partition(seed,n,k):
    rng=Random(seed);d=list(range(n));rng.shuffle(d)
    data=[(x,d[x]//k,TreeHash.leaf(x.to_bytes(8,"big"))) for x in range(n)]
    out={}
    for layout in ("chronological","morton","keyed"):
        a=Archive(data,layout);profiles={}
        for index in (0,1):
            batches=([set(range(s,s+k)) for s in range(0,n,k)] if index==0 else
                     [{r.x for r in a.sorted_rows[s:s+k]} for s in range(0,n,k)])
            costs=[]
            for q in batches:
                prog=a.program(q);costs.append(len(prog[1]))
            profiles["chronological" if index==0 else "keyed"]=dict(mean=sum(costs)/len(costs),maximum=max(costs))
        out[layout]=profiles
    return out


if __name__=="__main__":
    OUT.mkdir(exist_ok=True,parents=True)
    report=finite()
    report["aligned_batches"]={f"{n}/{k}":partition(514+n,n,k) for n,k in
                              ((2048,8),(8192,16),(32768,16),(65536,32))}
    (OUT/"finite.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report))
