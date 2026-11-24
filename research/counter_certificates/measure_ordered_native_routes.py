"""Compare fixed, earliest and optimized historical routes on identical approved CT and sumdb mapper output."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time
from types import SimpleNamespace

from check_four_slot_workloads import load
from check_named_prefix_patricia import inputs,calendar,trace
from coordinate_view_routing import split_runs
from ct_balance_log import route
from ct_semantic_index import varint
from dual_native_cut import flow_schedule
import external_prefix_caps as wire
from ordered_batch_reader import elementary,output
from ordered_view_evidence import Names,OrderedView,read_view,read_view_tree
from packed_digit_runs import require
from single_posting_merkle import Directory
from term_interval_portfolio import Period,optimum,price

AREA=Path('tmp/shared-native-query-cut-2026-11-24')


def material(case,n,w):
    rows,labels,leaves,sample,trust,mapper_seconds=inputs(case,n)
    dates=calendar(case,n,w)
    _,edits,views,parts,_=trace(labels,leaves,sample,trust,dates)
    _,_,_,anchor=load(case,w)
    require(sha256(b''.join(v.raw+v.mapping for v in views)).hexdigest()==anchor['original_native'],
            'different registered source trace')
    d=Directory()
    heads=[None]
    for changes,v in zip(edits,views[1:],strict=True):
        for _,k,head in changes:
            d.put(k,head)
        require(d.root==v.mapping,'different original Patricia root')
        heads.append(d.node)
    versions={route(k):([views[e].size for e,_ in hist],[node for _,node in hist]) for k,hist in parts.items()}
    archive=SimpleNamespace(native=heads,states=[SimpleNamespace(state=v) for v in views],versions=versions)
    return rows,labels,edits,views,archive,anchor,mapper_seconds


def run(case,n,w):
    cpus=sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpus[('go','sabre','argon').index(case)%len(cpus)]})
    flow_schedule(1,{}, {}, [(1,1)])
    rows,labels,edits,views,archive,anchor,mapper_seconds=material(case,n,w)
    pos=defaultdict(list)
    for p,names in enumerate(labels):
        for k in set(names):
            pos[k].append(p)
    keys=sorted(pos)
    hot=max(keys,key=lambda k:(len(pos[k]),k))
    never=b'missing-in-two-independent-native-root-control'
    require(never not in pos,'expected genuine absent key')
    pair=(len(views)//2,len(views)-1)
    sizes=[views[e].size for e in pair]
    out={}
    for mode in ('source-windows','overlapping','sparse'):
        rng=Random(8121)
        qs=[]
        def add(e,k,lo,hi,latest):
            v=views[e]
            qs.append([e,v.size,v.raw,k,lo,hi,latest,v.mapping])
        if mode=='source-windows':
            for e,v in enumerate(views):
                selected=rng.choice(edits[e-1])[0] if e and edits[e-1] else hot
                for k,last,offset in ((hot,False,0),(selected,True,0),(rng.choice(keys),True,1),(never,False,0)):
                    hi=max(0,v.size-offset)
                    add(e,k,max(0,hi-16),hi,last)
        elif mode=='overlapping':
            most=sorted(keys,key=lambda k:(-len(pos[k]),k))[:7]
            for _ in range(256):
                e=rng.choice(pair)
                size=views[e].size
                hi=rng.randrange(size//3,size+1)
                add(e,rng.choice([*most,never]),rng.randrange(max(1,hi//3)),hi,rng.choice([True,False]))
        else:
            for e in pair:
                hi=views[e].size
                for k in [hot,never,*rng.sample(keys,4)]:
                    add(e,k,max(0,hi-4),hi,True)
        distinct=sorted({(q[3],q[4],q[5],q[6]) for q in qs if q[4]<q[5]})
        latest={}
        truth=[]
        for _,_,_,k,lo,hi,last,_ in qs:
            ps=pos.get(k,())
            a,b=bisect_left(ps,lo),bisect_left(ps,hi)
            hits=ps[max(a,b-1) if last else a:b]
            truth.append(tuple((p,rows[p]) for p in hits))
            if last and lo<hi:
                latest[k,lo,hi,last]=hits[-1] if hits else None
        true=sha256(wire.encode(truth)).hexdigest()
        active=elementary(distinct,latest,sizes)
        pool={p for part in truth for p,_ in part}
        free=defaultdict(list)
        for p in sorted(pool):
            for k in set(labels[p]):
                free[route(k)].append(p)
        pub=Names(q[0] for q in distinct)
        timings={}
        for pruned in (False,True):
            trials=[]
            for _ in range(3):
                start=process_time()
                trees=[OrderedView(archive,e,active,pool,pub,coordinates=True,free_by_key=free,prune=pruned) for e in pair]
                trials.append(process_time()-start)
            timings['pruned' if pruned else 'full']=median(trials)
            weights=[{(i,k):v for k,v in t.periods.items()} for i,t in enumerate(trees)]
            if not pruned:
                unpruned_total=[sum(p.weight for p in side.values()) for side in weights]
                unpruned_nodes=[len(t.tree.nodes) for t in trees]
            else:
                require(unpruned_total==[sum(p.weight for p in side.values()) for side in weights],'changed expansion price')
        offsets=[0]
        for _,a,b in active:
            offsets.append(offsets[-1]+b-a)
        edges=set(offsets)
        for side in weights:
            for v in side.values():
                edges.update((v.first,v.last+1))
        edges=sorted(edges);ranks={p:i for i,p in enumerate(edges)}
        compressed=[{k:Period(ranks[v.first],ranks[v.last+1]-1,v.weight) for k,v in side.items()} for side in weights]
        forbidden=1+sum(p.weight for side in weights for p in side.values())+sum(len(varint(p)) for p in edges)
        unary=[]
        for i,(_,lo,hi) in enumerate(active):
            unary.extend([(forbidden if hi>sizes[0] else 0,0)]*(ranks[offsets[i+1]]-ranks[offsets[i]]))
        changes=[len(varint(p)) for p in edges[:-1]]
        t0=process_time();fit=optimum(len(unary),*compressed,fees=unary,switch_at=changes)
        solve=process_time()-t0
        one=[1]*len(unary)
        earliest=[int(a>0) for a,b in unary]
        cost=lambda opts:price(opts,*compressed,fees=unary,switch_at=changes)+(2 if opts else 0)
        switches=[edges[i] for i in range(1,len(unary)) if fit.choices[i]!=fit.choices[i-1]]
        ends=[*switches,edges[-1]]
        sides=split_runs(active,edges[-1],fit.choices[0],ends)
        lo=[0,*switches]
        intervals=list(zip(lo,ends))
        found={}
        checked=[]
        rowpool={p:rows[p] for p in pool}
        physical=0
        for i,(view,tree,sub) in enumerate(zip([views[e] for e in pair],trees,sides,strict=True)):
            if sub:
                buf=tree.encode_ranges(intervals[i^fit.choices[0]::2])
                physical+=len(buf)+4
                ans=read_view(view,pub,rowpool,buf,sub)
                checked.append((view,buf,sub))
                found.update(zip(sub,ans,strict=True))
        ordered=sorted(found,key=lambda q:(q[0],q[1]))
        require(output(qs,latest,ordered,[found[q] for q in ordered])==tuple(truth),'wrong historical original values')
        require(physical+sum(map(lambda p:len(varint(p)),switches))+2==cost(fit.choices),'wrong original serialized tariff')
        flow_times=[];skyline_times=[]
        read_times={'tree':[],'stream':[]}
        for rep in range(5):
            methods=('flow','skyline') if rep%2==0 else ('skyline','flow')
            for solver in methods:
                start=process_time()
                if solver=='flow':
                    fcost,_=flow_schedule(len(unary),*compressed,unary)
                    flow_times.append(process_time()-start)
                else:
                    scost=optimum(len(unary),*compressed,fees=unary).cost
                    skyline_times.append(process_time()-start)
            readers=(('tree',read_view_tree),('stream',read_view))
            for name,reader in (readers if rep%2==0 else reversed(readers)):
                start=process_time()
                got={};hashes={}
                for view,buf,sub in checked:
                    got.update(zip(sub,reader(view,pub,rowpool,buf,sub,hashes=hashes),strict=True))
                read_times[name].append(process_time()-start)
                require(got==found,'frontier verifiers disagree')
        flow_time=median(flow_times)
        skyline_time=median(skyline_times)
        require(fcost==scost,'flow and interval optimizer differ')
        out[mode]=dict(questions=len(qs),distinct_questions=len(distinct),demand_coordinates=edges[-1],cells=len(unary),
            proof_terms=[len(s) for s in compressed],genuine_dates=sizes,record_references=sum(map(len,truth)),
            raw_positions=len(pool),raw_payload_bytes=sum(len(rows[p]) for p in pool),solver_cpu=solve,
            no_switch_flow_cpu=flow_time,no_switch_skyline_cpu=skyline_time,answer_sha256=true,
            optimized_proof_bytes=cost(fit.choices),terminal_proof_bytes=cost(one),earliest_proof_bytes=cost(earliest),
            pruned_nodes=[len(t.tree.nodes) for t in trees],unpruned_nodes=unpruned_nodes,
            native_verified_cpu={k:median(v) for k,v in read_times.items()},
            native_construction_cpu=timings,source_runs=len(switches)+1)
        print(case,mode,edges[-1],len(unary),cost(fit.choices),cost(one),cost(earliest),timings,flush=True)
    AREA.mkdir(parents=True,exist_ok=True)
    (AREA/(case+'-large.json')).write_text(json.dumps(dict(measurements=out,source=anchor,
        mapper_seconds=mapper_seconds),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','argon'))
    args=p.parse_args()
    run(args.case,{'go':49152,'sabre':8192,'argon':24576}[args.case],0 if args.case=='go' else 32)
