"""Repeat genuine large direct/portable historical checks in the same fresh, pinned receiver process configuration."""

import argparse
import json
from statistics import median
from time import perf_counter

from check_language_handoff_service import detached
import language_handoff_service as service


def run(case,c,n,core,rounds,peak=False):
    base=service.ROOT;area=base/(case+'-'+str(c)+'-'+str(n)+'-wire');orig=base/(case+'-'+str(c)+'-'+str(n)+'-full')
    q=orig/'request';gold=(orig/'gold').read_bytes();dates=json.loads((orig/'producer.json').read_bytes())['dates']
    samples={'genesis':[],'endorsed':[]};high={k:[] for k in samples}
    for j in range(rounds):
        for name in (list(samples) if j%2==0 else list(reversed(samples))):
            dest=area/('maxrss-'+name+'.txt') if peak else None
            t=perf_counter();calls=detached(case,name,q,area/(name+'.wire'),dates,area/('clock-'+name+'.json'),core=core,peak_kib_file=dest)
            elapsed=perf_counter()-t;assert calls.returncode==0,calls.stderr[-850:];assert calls.stdout==gold
            samples[name].append(elapsed)
            if peak:high[name].append(int(dest.read_text()))
    result=dict(core=core,rounds=rounds,seconds=samples,median={k:median(v) for k,v in samples.items()})
    if peak:result['maximum_individual_process_kib']=high
    (area/('peaks.json' if peak else 'fresh-times.json')).write_text(json.dumps(result,indent=2)+'\n');print(case,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    p.add_argument('--peak',action='store_true');p.add_argument('--core',type=int,required=True);p.add_argument('--rounds',type=int,default=3);a=p.parse_args()
    run(a.case,a.c,a.n,a.core,a.rounds,a.peak)
