"""Check every small calendar against actual new Patricia hashes and solve signed-log windows."""

import argparse
from base64 import b64decode
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path
from random import Random
import subprocess
import sys

from balance_radix import Head
from check_ct_certified_service import policy
from ct_balance_log import route
import single_posting_merkle as merkle
from trace_publication import PatriciaEvents,perfect,price,reverse_rank_batch_nodes,solve


def materialized(records):
    tree=merkle.Directory()
    counts,states={},[set()]
    for i,keys in enumerate(records):
        for k in set(keys):
            counts[k]=counts.get(k,0)+1
            tree.put(k,Head(i+1,counts[k],sha256(i.to_bytes(8,"big")).digest()))
        stack=[tree.node] if tree.node else []
        reached=set()
        while stack:
            node=stack.pop()
            reached.add(node.digest)
            if type(node) is merkle.Branch:
                stack.extend((node.left,node.right))
        states.append(reached)
    return states


def check_batch_nodes():
    batches = snapshots = 0
    rng = Random(271)
    assert PatriciaEvents([]).expected_batch_nodes(0) == 0
    for n in range(1, 9):
        for keys in (list(range(n)), [1 << i for i in range(n)], rng.sample(range(256), n)):
            index = PatriciaEvents([keys], 256)
            for count in range(n+1):
                total = cases = 0
                for batch in combinations(keys, count):
                    prior = [k for k in keys if k not in batch]
                    states = materialized([(k,) for k in (*prior, *batch)])
                    total += len(states[-1]-states[len(prior)])
                    cases += 1
                assert index.expected_batch_nodes(count) == Fraction(total, cases)
                batches += cases
    for h in range(1, 7):
        n = 1 << h
        keys = [int(f"{i:0{h}b}"[::-1], 2) << (256-h) for i in range(n)]
        states = materialized([(k,) for k in keys])
        for stop in range(n+1):
            for start in range(stop+1):
                assert reverse_rank_batch_nodes(start, stop) == len(states[stop]-states[start])
                snapshots += 1
    return dict(uniform_subsets=batches, rank_grid_intervals=snapshots)


def check_small():
    rng=Random(743)
    traces=[list(v) for v in product(((),(0,),(1,2)),repeat=4)]
    traces.extend([[tuple(rng.choices(range(12),k=rng.randrange(4))) for _ in range(8)] for _ in range(70)])
    calendars=cases=0
    for records in traces:
        idx=PatriciaEvents(records,8)
        sets=[idx.at(i,keys) for i,keys in enumerate(records)]
        weights=[1]*len(idx.parent)
        tree=materialized(records)
        for start in (0,len(records)//2):
            trace=sets[start:]
            n=len(trace)
            for gap in (1,2,4,7):
                best=None
                for mask in range(1 << (n-1)):
                    ends=tuple(i+1 for i in range(n-1) if mask & (1 << i))+(n,)
                    if max(b-a for a,b in zip((0,*ends),ends))>gap:
                        continue
                    known=tree[start].copy()
                    hashes=0
                    for t in ends:
                        new=tree[start+t]
                        hashes+=len(new-known)
                        known.update(new)
                    assert hashes==price(trace,weights,ends)
                    score=price(trace,weights,ends,start=start,raw=1,per_cut=3)
                    expected=hashes+3*len(ends)+perfect(start+n)-perfect(start)+sum((start+t).bit_count()-1 for t in ends)
                    assert score==expected
                    best=score if best is None else min(best,score)
                    calendars+=1
                plan=solve(trace,weights,gap,start=start,raw=1,per_cut=3)
                assert plan.price==best==price(trace,weights,plan.cuts,start=start,raw=1,per_cut=3)
                if gap.bit_count()==1 and start%gap==0:
                    grid=tuple(range(gap,n,gap))+(n,)
                    assert price(trace,weights,grid,start=start,raw=1,per_cut=3)<=2*best
                cases+=1
    g=4
    pairs=[[] for _ in range(400)]
    for boundary in range(g,len(pairs),g):
        pairs[boundary-1].append(boundary//g)
        pairs[boundary].append(boundary//g)
    weights=[1]*101
    cuts=tuple(range(g,len(pairs)+1,g))
    opt=solve(pairs,weights,g)
    assert price(pairs,weights,cuts)==2*opt.price
    print(dict(traces=len(traces),calendars=calendars,optima=cases,edge_pairs=opt.price,**check_batch_nodes()))


def public(a):
    data=a.corpus.read_bytes()
    verify=([sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"])
    subprocess.run(verify,input=data,check=True,capture_output=True)
    raw=[b64decode(v,validate=True) for v in json.loads(data)["Texts"]]
    mapper=sha256(a.wasm.read_bytes()).digest()
    keys=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,len(raw),256):
            keys.extend(tuple(route(k) for k in set(row)) for row in project(raw[i:i+256]))
    assert 0<=a.start<len(raw) and a.start%a.gap==0
    idx=PatriciaEvents(keys)
    events=[idx.at(i,keys[i]) for i in range(a.start,len(raw))]
    n=len(events)
    grid=tuple(range(a.gap,n,a.gap))+(n,)
    leaf=[int(x) for x in idx.is_leaf]
    nodes=[1]*len(leaf)
    def components(cuts):
        return dict(batches=len(cuts),changed_keys=price(events,leaf,cuts),
                    new_patricia_hashes=price(events,nodes,cuts),
                    raw_folds=sum((a.start+t).bit_count()-1 for t in cuts))
    plans=[]
    for kind, weights in (("source-keys",leaf),("patricia-nodes",nodes)):
        for charge in (0,8,64,512):
            opt=solve(events,weights,a.gap,start=a.start,raw=1,per_cut=charge)
            fixed=price(events,weights,grid,start=a.start,raw=1,per_cut=charge)
            assert opt.price==price(events,weights,opt.cuts,start=a.start,raw=1,per_cut=charge)
            assert fixed<=2*opt.price
            plans.append(dict(kind=kind,per_publication=charge,minimum=opt.price,uniform=fixed,
                              cuts=opt.cuts,**components(opt.cuts)))
    result=dict(corpus=sha256(data).hexdigest(),mapper=mapper.hex(),start=a.start,end=len(raw),gap=a.gap,
                raw_perfect=perfect(len(raw))-perfect(a.start),grid=components(grid),plans=plans)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,separators=(",",":"))+"\n")
    print(json.dumps(dict(grid=result["grid"],best=[(p["kind"],p["per_publication"],p["batches"],
          p["minimum"],p["uniform"]) for p in plans])),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("verifier","corpus","reader","wasm","output"):
        p.add_argument(f,type=Path,nargs="?")
    p.add_argument("--start",type=int,default=0)
    p.add_argument("--gap",type=int,default=16)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    a=p.parse_args()
    if a.corpus:
        public(a)
    else:
        check_small()
