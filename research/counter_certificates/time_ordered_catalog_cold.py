"""Measure already-verified catalogue/source controls in equal fresh single-core receivers."""

from hashlib import sha256
import json
import os
from pathlib import Path
from resource import RUSAGE_CHILDREN, getrusage
from statistics import median
import subprocess
import sys
from time import perf_counter, process_time

from check_ordered_catalog_source import AREA
from external_prefix_caps import decode,encode
from ordered_catalog_cold_crossover import cold
from packed_digit_runs import require


def cpu():
    used=getrusage(RUSAGE_CHILDREN)
    return process_time()+used.ru_utime+used.ru_stime


def worker(query):
    q=decode(Path(query).read_bytes())
    before=perf_counter(); used=cpu()
    value=encode(cold('sabre',q,sys.stdin.buffer.read()))
    elapsed=perf_counter()-before
    spent=cpu()-used
    print(json.dumps(dict(wall_seconds=elapsed,cpu_seconds=spent,answer_sha256=sha256(value).hexdigest())))


def compare(folder):
    core=min(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{core})
    options=('catalogue','raw','carry','bplus')
    result={}
    for case in json.loads((folder/'new.json').read_text()):
        name=case['cohort']
        root=folder/name
        readings={m:[] for m in options}
        sources={m:(root/(m+'.wire')).read_bytes() for m in options}
        cmd=[sys.executable,Path(__file__).resolve(),'--timed',root/'query']
        for rotation in range(3):
            for mode in options[rotation:]+options[:rotation]:
                reply=subprocess.run(cmd,input=sources[mode],capture_output=True,check=True)
                stats=json.loads(reply.stdout)
                require(stats.pop('answer_sha256')==case[mode]['answers_sha256'],'different timed public result')
                readings[mode].append(stats)
        result[name]={mode:dict(bytes=len(sources[mode]),samples=values,
                                median={key:median(v[key] for v in values) for key in values[0]})
                      for mode,values in readings.items()}
        print(name,[(k,round(v['median']['wall_seconds'],3)) for k,v in result[name].items()],flush=True)
    (folder/'timing.json').write_text(json.dumps(dict(one_cpu=core,rounds=3,queries=result),indent=2)+'\n')


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--timed':
        worker(sys.argv[2])
    else:
        compare(AREA/'sabre464/crossover')
