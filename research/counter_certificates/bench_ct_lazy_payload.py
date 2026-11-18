"""Compare historical proof generation, canonical CBOR transport and verification on equal certified roots."""

import argparse
from collections import Counter
import gc
from hashlib import sha256
import json
from random import Random
from time import perf_counter_ns

import cbor2

from ct_lazy_payload import Archive, NativeWindow, TailBlock, read_adaptive
from ct_semantic_epoch import CountedProof
from ct_semantic_index import KeyPath, PayloadProof
from rfc_catalog_query import consistency_path
from vindex_history import Opening


def path_obj(p):
    return None if p is None else [p.key,p.value,p.steps]


def parse_path(p):
    return None if p is None else KeyPath(p[0],p[1],tuple((d,h) for d,h in p[2]))


def view_obj(v):
    return None if v is None else [v.before,v.hits,v.after,v.hidden,v.ops]


def parse_view(v):
    return None if v is None else Opening(v[0],tuple(v[1]),v[2],tuple(v[3]),v[4])


def serialize(proof):
    if type(proof) is CountedProof:
        p=proof.payload
        obj=[2,path_obj(p.key_path),view_obj(p.opening),p.records,p.boundaries,proof.count,proof.posting]
    else:
        obj=[0 if proof.tail is None else 1,path_obj(proof.key_path),view_obj(proof.opening),
             proof.records,proof.original_siblings]
        if proof.tail is not None:
            t=proof.tail
            obj.extend([proof.raw_count,path_obj(t.key_path),t.count,t.posting,t.rank,t.hidden])
    return cbor2.dumps(obj,canonical=True)


def deserialize(wire):
    # Canonical arrays below are produced by this benchmark; all security
    # checks on the decoded evidence are performed by the actual read protocol.
    obj=cbor2.loads(wire)
    tag,path,view,raw=obj[:4]
    key,opening,records=parse_path(path),parse_view(view),tuple(raw)
    if tag==2 and len(obj)==7:
        return CountedProof(PayloadProof(key,opening,records,tuple(obj[4])),obj[5],obj[6])
    if tag==0 and len(obj)==5:
        return NativeWindow(key,opening,records,tuple(obj[4]),len(records),None)
    if tag==1 and len(obj)==11:
        t=TailBlock(parse_path(obj[6]),obj[7],obj[8],obj[9],tuple(obj[10]))
        return NativeWindow(key,opening,records,tuple(obj[4]),obj[5],t)
    raise ValueError('invalid benchmark envelope')


def populate(full, stride=1):
    index=Archive(1,2,retain_all=full,stride=stride)
    n=1<<15
    for p in range(n):
        labels=[b'dense']
        if p % 64==0:
            labels.append(b'sparse')
        if p<4096 or (p>=8191 and (p-8191)%64==0):
            labels.append(b'changed')
        if p<n//2 or p==n-1:
            labels.append(b'late')
        raw=p.to_bytes(4,'big')+sha256(p.to_bytes(8,'big')).digest()
        index.append(raw,labels)
    index.publish()
    return index


def cases(index, nqueries, seed):
    n=len(index.records)
    rng=Random(seed)
    by_type={}
    head=index.raw.at(n)
    for name in ('dense','sparse','changed','latest','absent'):
        queries=[]
        for _ in range(nqueries):
            latest=False
            if name=='changed':
                key=b'changed'; low=rng.randrange(4048,4096); high=8192+64*rng.randrange(32,96)
            elif name=='sparse':
                key=b'sparse'; low=rng.randrange(n-64*96); high=low+64*rng.randrange(32,96)
            elif name=='dense':
                key=b'dense'; low=rng.randrange(n-96); high=low+rng.randrange(32,96)
            elif name=='latest':
                key=rng.choice([b'dense',b'sparse',b'late',b'changed']); high=rng.randrange(1,n+1)
                low=rng.randrange(high); latest=True
            else:
                key=b'absent'; high=rng.randrange(1,n+1);low=rng.randrange(high)
            pin=rng.randint(high,n)
            queries.append((pin,index.raw.at(pin).root,key,low,high,latest,consistency_path(head,pin)))
        by_type[name]=queries
    return by_type


def run_method(index,mode,queries):
    gen=verify=total=wire_bytes=outputs=0
    routes=Counter()
    for pin,root,key,low,high,latest,consistency in queries:
        before=perf_counter_ns()
        reply,_=index.query(pin,key,low,high,latest,mode=mode)
        wire=serialize(reply)
        middle=perf_counter_ns()
        received=deserialize(wire)
        answer=read_adaptive(index.state,pin,root,key,low,high,latest,received,consistency)
        after=perf_counter_ns()
        gen+=middle-before
        verify+=after-middle
        total+=after-before
        wire_bytes+=len(wire)
        outputs+=len(answer)
        routes['bound' if type(reply) is CountedProof else ('mixed' if reply.tail is not None else 'native')]+=1
    k=len(queries)
    return dict(generation_us=gen/k/1000,verification_us=verify/k/1000,total_us=total/k/1000,
                bytes=wire_bytes/k,records=outputs/k,routes=dict(routes))


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--queries',type=int,default=96)
    p.add_argument('--rounds',type=int,default=4)
    p.add_argument('--seed',type=int,default=723)
    p.add_argument('--reverse-build',action='store_true')
    p.add_argument('--coarse-stride',type=int,help='compare coarse and full-resolution archives in the same process')
    args=p.parse_args()
    specs=[('lazy',False,1),('all',True,1)]
    if args.coarse_stride:
        specs.extend([('coarse_late',False,args.coarse_stride),('coarse_all',True,args.coarse_stride)])
    if args.reverse_build:
        specs.reverse()
    archives={name:populate(full,stride) for name,full,stride in specs}
    lazy,full=archives['lazy'],archives['all']
    assert all(db.state==lazy.state for db in archives.values())
    methods=[('native',lazy,'native'),('always_bound',full,'bound'),('full_choice',full,None),('lazy',lazy,None)]
    if args.coarse_stride:
        methods=[('native',lazy,'native'),('always_bound',full,'bound'),('coarse_bound',archives['coarse_all'],'bound'),
                 ('lazy',lazy,None),('coarse_late',archives['coarse_late'],None),('coarse_choice',archives['coarse_all'],None)]
    queries=cases(lazy,args.queries,args.seed)
    for workload,rows in queries.items():
        # Every method is checked on the exact same individual pairs and bytes before timing.
        for pin,root,key,low,high,latest,consistency in rows:
            reference=None
            for _,idx,mode in methods:
                obj,_=idx.query(pin,key,low,high,latest,mode=mode)
                fresh=deserialize(serialize(obj))
                a=read_adaptive(idx.state,pin,root,key,low,high,latest,fresh,consistency)
                if reference is None: reference=a
                else: assert reference==a
    samples=[]
    for r in range(args.rounds):
        for j,(workload,rows) in enumerate(queries.items()):
            for k in range(len(methods)):
                name,idx,mode=methods[(k+r+j)%len(methods)]
                gc.collect()
                samples.append(dict(round=r,workload=workload,method=name,**run_method(idx,mode,rows)))
    storage={}
    for name,idx in archives.items():
        nodes,gaps=idx.auxiliary_words()
        storage[name]=dict(retained=nodes,gap_counters=gaps,live_peaks=sum(len(s.bound.peaks) for s in idx.by_key.values()))
    print(json.dumps(dict(records=len(lazy.records),queries=args.queries,rounds=args.rounds,seed=args.seed,
                          storage=storage,samples=samples)))
