"""Replay the same noisy batches through hash layouts with exact, sampled, recency and future-known grouping."""

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from time import process_time
from types import SimpleNamespace

from check_cochange_layout_cost import reverse
from check_cochange_source import flat_update
from cochange_archive_storage import directory
from cochange_merkle_map import EMPTY,Ref,Session
from cochange_recent_control import apply
from measure_cohort_original_layout import FixedBuckets
from sampled_cohort_index import update


def batches(g,size,clean,warm):
    n = g*size
    order = [reverse(j,g) for j in range(g)]
    epochs = [list(range(n))]
    for _ in range(warm):
        epochs.extend([list(range(i,n,g)) for i in order])
    for bit in range((size-1).bit_length()):
        epochs.append([k for k in range(n) if (k//g)>>bit&1])
    cut = len(epochs)
    for _ in range(clean):
        epochs.extend([list(range(i,n,g)) for i in order])
    heads = {}
    frames = []
    for e,changed in enumerate(epochs):
        updates = []
        for k in changed:
            h = sha256(k.to_bytes(8,'big')+e.to_bytes(8,'big')).digest()
            updates.append((k,heads.get(k),h))
            heads[k]=h
        frames.append(updates)
    return frames,cut,heads


def trace(method,frames,cut,heads,g,prob,seed):
    coin = Random(seed)
    store = {}
    groups = births = flat = EMPTY
    where = {}
    states = []
    checks = []
    counters = []
    mask = []
    oracle = FixedBuckets({k:k%g for k in heads}) if method=='oracle' else None
    cpu = process_time()
    for i,rows in enumerate(frames):
        if method=='flat':
            flat,session = flat_update(store,flat,rows)
            states.append(flat)
            counters.append(session.creations)
        elif oracle:
            old = oracle.creations
            oracle.append(rows)
            counters.append(oracle.creations-old)
        else:
            s = Session(store=store)
            hints = [where.get(k) for k,_,_ in rows]
            bit = int(coin.random()<prob) if method=='sampled' else int(method=='exact')
            if method in ('recent','keep'):
                births,groups,moves = apply(s,births,groups,rows,hints,i+1,keep_complete=method=='keep')
                where.update(moves)
            else:
                births,groups,moves,_ = update(s,births,groups,rows,hints,bit)
                where.update((k,int.from_bytes(new,'big')) for k,_,new in moves)
            mask.append(bit)
            states.append(SimpleNamespace(births=births,groups=groups))
            counters.append(s.creations)
            if i==cut-1 or i==len(frames)-1:
                checks.append(groups.count)
    seconds = process_time()-cpu
    if oracle:
        archive = directory(oracle.states,oracle.store,grouped=True)
    else:
        archive = directory(states,store,grouped=method!='flat')
    for k,expected in heads.items():
        if oracle:
            s = Session(store=oracle.store)
            ref = s.find(oracle.top,oracle.ids[k%g])
            value = s.find(Ref.read(ref),k)
        elif method=='flat':
            value = Session(store=store).find(flat,k)
        else:
            s = Session(store=store)
            value = s.find(Ref.read(s.find(groups,where[k])),k)
        assert value==expected
    return dict(total=sum(counters),later=sum(counters[cut:]),bytes=archive['bytes'],cpu_seconds=seconds,
                groups_at_noise_and_end=checks,sampled=sum(mask),seed=seed)


def run(dest,g,size):
    clean,warm = 8,5
    frames,cut,heads = batches(g,size,clean,warm)
    R = (size-1).bit_length()
    result = {}
    for method in ('flat','oracle','recent','keep','exact','never','sampled'):
        runs = [trace(method,frames,cut,heads,g,1/(R+1),seed) for seed in (range(9) if method=='sampled' else [0])]
        result[method] = dict(median={k:median(x[k] for x in runs) for k in ('total','later','bytes','cpu_seconds')},
                              runs=runs)
    dest.mkdir(parents=True,exist_ok=True)
    (dest/'noisy-layout.json').write_text(json.dumps(dict(G=g,size=size,warm=warm,clean=clean,
            dirty_dates=R,first_clean_after=cut,results=result),indent=2)+'\n')
    print({k:v['median'] for k,v in result.items()},flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('out',type=Path);p.add_argument('--groups',type=int,default=32)
    p.add_argument('--size',type=int,default=16)
    args=p.parse_args()
    run(args.out,args.groups,args.size)
