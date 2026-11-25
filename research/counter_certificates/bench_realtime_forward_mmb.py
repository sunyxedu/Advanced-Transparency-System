"""Run the same compiled SHA implementation in alternating order against every upstream root."""

import argparse
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from check_realtime_forward_mmb import OUT


def run(case, executable, rounds):
    cpu = min(os.sched_getaffinity(0))
    output = subprocess.check_output(['taskset','-c',str(cpu),executable,OUT/(case+'-f-mmb.leaves'),
                                      OUT/(case+'-f-mmb.roots'),str(rounds)],text=True)
    (OUT/(case+'-native-times.txt')).write_text(output)
    fields = 'round rows sum_ns p99_ns p999_ns max_ns heavy_n heavy_median_ns heavy_p99_ns'.split()
    samples = {}
    for line in output.splitlines():
        method, *values = line.split()
        samples.setdefault(method,[]).append(dict(zip(fields,map(int,values),strict=True)))
    assert all(len(v) == rounds for v in samples.values()) and set(samples) == {'ordinary','prepared'}
    medians = {m:{k:median(v[k] for v in rows) for k in fields if k != 'round'} for m,rows in samples.items()}
    return dict(cpu=cpu,compiler=subprocess.check_output(['c++','--version'],text=True).splitlines()[0],
                openssl=subprocess.check_output(['openssl','version'],text=True).strip(),rounds=rounds,
                timing='pinned CPU; per-head steady_clock; leaf digest prepaid, external old root checked afterward',
                heavy='same calendar for both: pre-existing partial rebag requires at least ten non-leaf SHA calls',
                samples=samples,median=medians)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+',help='original inputs from check_realtime_forward_mmb.py')
    parser.add_argument('--rounds',type=int,default=11)
    opts = parser.parse_args()
    if opts.rounds < 1:
        parser.error('rounds must be positive')
    executable = OUT/'native-forward-mmb'
    subprocess.run(['c++','-O3','-std=c++20','-Wno-deprecated-declarations',
                    Path(__file__).with_suffix('.cpp'),'-lcrypto','-o',executable],check=True)
    for case in opts.cases:
        result = run(case,executable,opts.rounds)
        (OUT/(case+'-native-times.json')).write_text(json.dumps(result,indent=2)+'\n')
        print(case,result['median'],flush=True)
