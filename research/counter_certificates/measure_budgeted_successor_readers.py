"""Time independent proof generators with matched chronology, proofs, query-local sharing and native input data."""

import argparse
from copy import copy
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from time import perf_counter_ns, process_time_ns

from budgeted_successor_archive import catalogue,decode,encode,memoized_states,open_catalogue,regular,spans_for
from check_shared_native_histories import querysets
from check_shared_successor import material
import extended_successor as chain
import shared_successor_queries as service


def run(case,n,base,rounds,core):
    if core is not None:
        os.sched_setaffinity(0,{core})
    s,index,_,_,_,_ = material(case,n)
    file = base/(case+str(n))
    file.mkdir(parents=True,exist_ok=True)
    metadata = catalogue(index)
    common = open_catalogue(metadata,n)
    variants = {}
    for label,joins,stride in [('dense',0,1),('bounded',15,8),('base-only',2*len(index.rows)+2,len(index.rows)+1)]:
        blob,layout = encode(index,regular(index,0),joins,stride)
        view,points,counters = decode(common,blob)
        variants[label] = view,points,counters,dict(bytes=len(blob),**layout)
    report = dict(core=core,rounds=rounds,common_catalogue=len(metadata),
                  archives={k:x[3] for k,x in variants.items()},sessions={})
    for name,(q,_) in querysets(s,case,n).items():
        problem,_ = service.prepare(s,index,'ordinary',q)
        runs = {k:[] for k in variants}
        gold = None
        for j in range(rounds):
            order = list(variants)
            for label in order[j%len(order):]+order[:j%len(order)]:
                view,points,meter,_ = variants[label]
                p = copy(problem)
                p.index = view
                for key in meter:
                    meter[key]=0
                start,cpu = perf_counter_ns(),process_time_ns()
                with memoized_states():
                    body,_ = chain.make(p,spans_for(p,points,0),s.raw,compact=True)
                elapsed,used = perf_counter_ns()-start,process_time_ns()-cpu
                digest = sha256(body).hexdigest()
                gold = digest if gold is None else gold
                assert digest==gold
                runs[label].append((elapsed,used,meter.copy()))
        result = {k:dict(wall_ms=median(x[0] for x in v)/1e6,cpu_ms=median(x[1] for x in v)/1e6,
                         wall_samples_ns=[x[0] for x in v],work=v[0][2]) for k,v in runs.items()}
        assert all(all(x[2]==v[0][2] for x in v) for v in runs.values())
        report['sessions'][name] = dict(questions=len(q),body_sha256=gold,results=result)
    (file/'provider-time.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,n,{k:{label:round(row['wall_ms'],3) for label,row in val['results'].items()}
                           for k,val in report['sessions'].items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('base',type=Path)
    p.add_argument('--rounds',type=int,default=9);p.add_argument('--core',type=int)
    a=p.parse_args()
    run(a.case,a.n,a.base,a.rounds,a.core)
