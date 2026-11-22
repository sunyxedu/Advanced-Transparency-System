"""Repeat genuine large direct/portable historical checks in the same fresh, pinned receiver process configuration."""

import argparse
import json
from statistics import median
from time import perf_counter

from check_language_handoff_service import detached
import language_handoff_service as service


def run(case,c,n,core,rounds):
    base=service.ROOT;area=base/(case+'-'+str(c)+'-'+str(n)+'-wire');orig=base/(case+'-'+str(c)+'-'+str(n)+'-full')
    q=orig/'request';gold=(orig/'gold').read_bytes();dates=json.loads((orig/'producer.json').read_bytes())['dates']
    samples={'genesis':[],'endorsed':[]}
    for j in range(rounds):
        for name in (list(samples) if j%2==0 else list(reversed(samples))):
            t=perf_counter();calls=detached(case,name,q,area/(name+'.wire'),dates,area/('clock-'+name+'.json'),core=core)
            elapsed=perf_counter()-t;assert calls.returncode==0,calls.stderr[-850:];assert calls.stdout==gold
            samples[name].append(elapsed)
    result=dict(core=core,rounds=rounds,seconds=samples,median={k:median(v) for k,v in samples.items()})
    (area/'fresh-times.json').write_text(json.dumps(result,indent=2)+'\n');print(case,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    p.add_argument('--core',type=int,required=True);p.add_argument('--rounds',type=int,default=3);a=p.parse_args()
    run(a.case,a.c,a.n,a.core,a.rounds)
