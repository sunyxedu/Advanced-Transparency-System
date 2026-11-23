"""Compare optimized C++ direct splits and exact packed convolution on equal signatures; measure entire-process peak RSS."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess

from subset_convolution_layout import optimize


def original_score(tree,masks):
    if type(tree) is int:
        return masks[tree],0,[tree]
    a,left,lk = original_score(tree[0],masks)
    b,right,rk = original_score(tree[1],masks)
    union = a|b
    return union,left+right+union.bit_count(),lk+rk


def run(area,core,sizes):
    area.mkdir(parents=True,exist_ok=True)
    src = Path(__file__).parent/'native_traffic_planner/exact.cpp'
    target = area/'exact'
    compiler = subprocess.check_output(['g++','--version'],text=True).splitlines()[0]
    flags = ['-O3','-march=native','-std=c++20','-Wall','-Wextra','-Werror']
    subprocess.run(['g++',*flags,src,'-lgmpxx','-lgmp','-o',target],check=True)
    rng = Random(472)
    report = dict(core=core,compiler=compiler,flags=flags,source_sha256=sha256(src.read_bytes()).hexdigest(),profiles={})
    timefile = area/'latest.time'
    for r in sizes:
        masks = rng.sample(range(1,512),r)
        data = (str(r)+' '+' '.join(map(str,masks))+'\n').encode()
        runs = {k:[] for k in ('direct','convolution')}
        correct = None
        for methods in [('direct','convolution'),('convolution','direct')]:
            for method in methods:
                p = subprocess.run(['taskset','-c',str(core),'/usr/bin/time','-f','%U %S %e %M','-o',timefile,
                                    target,method],input=data,capture_output=True,check=True)
                result = json.loads(p.stdout)
                _,cost,ids = original_score(result['tree'],masks)
                assert sorted(ids)==list(range(r)) and result['cost']==cost
                correct = cost if correct is None else correct
                assert correct==cost
                user,system,wall,rss = timefile.read_text().split()
                runs[method].append(dict(cpu=float(user)+float(system),wall=float(wall),max_rss_kib=int(rss)))
        if r<=12:
            assert optimize(dict(enumerate(masks)),[1]*9).joins==correct
        med = {m:{k:median(v[k] for v in values) for k in values[0]} for m,values in runs.items()}
        report['profiles'][r] = dict(cost=correct,masks=masks,medians=med,trials=runs)
        (area/'timing.json').write_text(json.dumps(report,indent=2)+'\n')
        print(r,correct,med,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path)
    p.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)));p.add_argument('--sizes',type=int,nargs='+',
                     default=[8,12,14,16,18,20])
    a=p.parse_args();run(a.out,a.core,a.sizes)
