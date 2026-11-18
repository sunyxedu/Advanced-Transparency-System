"""Compare private epoch witness generation on identical pre-certified emissions and public old roots."""

import argparse
import gc
import json
from random import Random
from time import perf_counter_ns

from ct_semantic_epoch import Archive
from check_ct_semantic_epoch import local_statement


def streams(size,seed):
    width=(size-1).bit_length()
    old=[b'm'+format(i,f'0{width}b').encode() for i in range(size)]
    rng=Random(seed)
    sparse=rng.sample(old,min(8,size))
    subsets={
        'all_existing':old,
        'disjoint_prefix':[b'a'+k[1:] for k in old],
        'sparse_existing':sparse,
        'mixed':rng.sample(old,size//4)+[b'm'+k[1:]+b'.child' for k in rng.sample(old,size//4)],
    }
    return old,subsets


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--keys',type=int,default=1024)
    p.add_argument('--rounds',type=int,default=8)
    p.add_argument('--seed',type=int,default=433)
    a=p.parse_args()
    old,subsets=streams(a.keys,a.seed)
    base=local_statement([b'old'],[old])
    samples=[]
    for w,(name,keys) in enumerate(subsets.items()):
        local=local_statement([b'new'],[keys])
        reference=None
        for r in range(a.rounds):
            for j in range(2):
                merged=bool((r+j+w)%2)
                db=Archive(merged=merged)
                db.prepare([b'old'],[old],base)
                gc.collect()
                start=perf_counter_ns()
                tape,before,after,count=db.prepare([b'new'],[keys],local)
                elapsed=perf_counter_ns()-start
                if reference is None:reference=(before,after)
                else:assert reference==(before,after)
                samples.append(dict(workload=name,overlay=merged,round=r,ms=elapsed/1e6,bytes=len(tape),
                                    splits=count['old_splits'],touched=count['touched']))
    print(json.dumps(dict(keys=a.keys,rounds=a.rounds,seed=a.seed,samples=samples)))
