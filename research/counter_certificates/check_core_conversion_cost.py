"""Measure a cold native conversion on a single CPU and require the complete-leaf control to reproduce its root."""

import argparse,gc,json,os
from pathlib import Path
from statistics import median
from time import perf_counter_ns,process_time_ns

from age_core_recode import CoreTree,SharedCores,geometry,recode,uniform_root
from check_sorted_edit_edges import config
from validity_history import History


def timed(f,expected,reps):
    cpu=[];wall=[]
    for _ in range(reps):
        geometry.cache_clear()
        c=process_time_ns();w=perf_counter_ns()
        result=f()
        wall.append(perf_counter_ns()-w);cpu.append(process_time_ns()-c)
        assert result==expected
    return dict(repeats=reps,median_process_us=median(cpu)/1000,median_elapsed_us=median(wall)/1000,
                min_process_us=min(cpu)/1000,max_process_us=max(cpu)/1000)


def run(a):
    if hasattr(os,'sched_getaffinity'):
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    s,m,old=config(a)
    index=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)],uniform=True)
    leaves=[v.digest() for v in index.objects];n=len(leaves);out={}
    for pair in ((3,1),(2,3)):
        for rounded in (False,True):
            table=SharedCores(index,*pair,rounded=rounded)
            wire=b''.join(table.cells)
            def full():
                shape=geometry(n,*pair,rounded)
                blocks=[uniform_root((1,leaves[i]) for i in range(v.start,v.start+v.size)) for v in shape.logical]
                assert uniform_root((v.size,h) for v,h in zip(shape.logical,blocks,strict=True))==index.root
                return CoreTree(shape,blocks).root
            def shared():return recode(n,index.root,*pair,wire,rounded=rounded)
            assert full()==shared()==table.root
            gc.collect()
            key=('compact' if rounded else 'exact')+str(pair[0])+str(pair[1])
            out[key]=dict(root=table.root.hex(),opaque_leaves=n,opaque_cores=len(table.cells),
                full_joins=n+len(table.cells)-2,shared_joins=2*(len(table.cells)-1),
                complete=timed(full,table.root,7),shared=timed(shared,table.root,151))
    (a.root/'large-recoding/cpu.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    return {k:[v[x]['median_process_us'] for x in ('complete','shared')] for k,v in out.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'));a=p.parse_args()
    print(json.dumps(run(a)))
