"""Matched post-normalization timings of historical layouts on original signed mapper outputs."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from time import process_time_ns,perf_counter_ns
import tracemalloc

from check_lifetime_transpose import AREA
from check_named_prefix_patricia import inputs,calendar
import checkpoint_manifest as manifests
import external_prefix_caps as caps
from lifetime_transpose_source import source_versions,instantiate
from packed_digit_runs import require


HERE=Path(__file__).resolve()
CASES=(('go',49152,0),('sabre',8192,32),('argon',24576,32))
METHODS=('stable','dyadic','sqrt','alon','linear','linear-density','flat','grouped')


def captured(case,n,w):
    _,labels,leaves,origin,trust,_=inputs(case,n);frames=[];start=0
    for end in calendar(case,n,w):
        m,_=manifests.from_leaves(trust.policy,start,leaves[start:end],labels[start:end]);start=end;frames.append(m)
    epochs,lives,events=source_versions(frames)
    check=sha256()
    for f in events:check.update(caps.encode([[k,h] for k,h in sorted(f.items())]))
    previous=json.loads((AREA/(case+str(n)+'-replay.json')).read_text())
    require(check.hexdigest()==previous['events_sha256'] and origin.tree.at(n).root.hex()==previous['source_root'],
            'inputs differ from original verified replay')
    d=AREA/(case+str(n)+'-events.cbor')
    d.write_bytes(caps.encode([b'LTbench1',trust.policy,origin.tree.at(n).root,epochs,lives]))
    return d,check.hexdigest()


def child(path,method,mem,cpu):
    os.sched_setaffinity(0,{cpu})
    tag,_,_,epochs,lives=caps.decode(path.read_bytes());require(tag==b'LTbench1','invalid normalizer fixture')
    if mem:tracemalloc.start()
    c=process_time_ns();w=perf_counter_ns()
    h=instantiate(epochs,lives,method)
    wall=perf_counter_ns()-w;ct=process_time_ns()-c
    memory=tracemalloc.get_traced_memory() if mem else [None,None]
    if mem:tracemalloc.stop()
    sha=sha256(b''.join(r.wire() for r in h.roots)).hexdigest()
    print(json.dumps([ct,wall,*memory,sha]),flush=True)


def measure(repetitions):
    cpu=min(os.sched_getaffinity(0));result={}
    for k,n,width in CASES:
        path,trace=captured(k,n,width);raw={m:[] for m in METHODS}
        for i in range(repetitions+1):
            for mode in METHODS[i%len(METHODS):]+METHODS[:i%len(METHODS)]:
                args=[sys.executable,str(HERE),'child',str(path),mode,str(cpu)]
                if i==repetitions:args.append('--memory')
                data=json.loads(subprocess.check_output(args,text=True));raw[mode].append(data)
        stats={}
        for method,rows in raw.items():
            observed={r[-1] for r in rows};require(len(observed)==1,'different root timestamps across matched runs')
            stats[method]=dict(cpu_seconds=median(v[0]/1e9 for v in rows[:-1]),wall_seconds=median(v[1]/1e9 for v in rows[:-1]),
                traced_live_bytes=rows[-1][2],traced_peak_bytes=rows[-1][3],root_sequence_sha256=rows[0][-1],
                trials=[[v[0],v[1]] for v in rows[:-1]])
        result[k+str(n)]=dict(cpu=cpu,repetitions=repetitions,original_events_sha256=trace,raw_file_sha256=sha256(path.read_bytes()).hexdigest(),results=stats)
        (AREA/'matched-build.json').write_text(json.dumps(result,indent=2)+'\n');print(k,n,{m:round(v['cpu_seconds'],4) for m,v in stats.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode');p.add_argument('path',nargs='?');p.add_argument('layout',nargs='?')
    p.add_argument('cpu',nargs='?',type=int);p.add_argument('--memory',action='store_true');p.add_argument('--trials',type=int,default=3)
    a=p.parse_args()
    if a.mode=='child':child(Path(a.path),a.layout,a.memory,a.cpu)
    else:measure(a.trials)
