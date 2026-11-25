"""Price per-occurrence CPU on the original input with immutable eager and paced SHA catalogues."""

import argparse
from collections import Counter
import gc
import json
import os
import platform
from pathlib import Path
from statistics import median
from time import process_time_ns

from check_catalog_splice_source import collect
from ct_cold_disclosure import TreeHash
from delayed_run_schedule import Span
from entropy_ready_catalog import merge_steps
from entropy_ready_fold import EMPTY, FlatHistory, extend
from ordered_catalog_splice import leaf
from posting_block_catalog import Cell, combine


class Eager:
    """A direct cumulative fold needs only one new head hash after the eager carries pop."""
    def __init__(self, yielding):
        self.yielding = yielding
        self.counts = Counter()
        self.peaks = []
        self.history = {}
        self.heads = [EMPTY]

    def append(self, node):
        key = node.head.lo[0]
        rank = self.counts[key]
        self.counts[key] += 1
        t = len(self.heads)
        cell = Cell(node, [(rank,node)])
        self.history[Span(t-1,0)] = cell
        while self.peaks and self.peaks[-1][0].root.head.n == cell.root.head.n:
            prior, _ = self.peaks.pop()
            if self.yielding:
                operations = merge_steps(prior,cell)
                while True:
                    try:
                        next(operations)
                    except StopIteration as done:
                        cell = done.value
                        break
            else:
                cell, _, _ = combine(prior,cell)
            width = cell.root.head.n
            self.history[Span(t-width,width.bit_length()-1)] = cell
        head = extend(self.peaks[-1][1] if self.peaks else EMPTY,cell.root.head.digest)
        self.peaks.append((cell,head))
        self.heads.append(head)


def trial(mode, nodes):
    gc.collect()
    h = FlatHistory() if mode == 'paced-direct' else Eager(mode == 'eager-same-steps')
    times = []
    start = process_time_ns()
    for node in nodes:
        before = process_time_ns()
        h.append(node)
        times.append(process_time_ns()-before)
    total = process_time_ns()-start
    times.sort()
    return dict(total_cpu_ns=total, max_cpu_ns=times[-1],p99_cpu_ns=times[(99*len(times)-1)//100],
                p999_cpu_ns=times[(999*len(times)-1)//1000],
                last_digest=(h.head(h.time) if mode == 'paced-direct' else h.heads[-1]).hex())


def run(case, rounds):
    rows, _, _, _, source, _, _ = collect(case)
    nodes = []
    for ordinal, (row,names) in enumerate(zip(rows,source,strict=True)):
        digest = TreeHash.leaf(row)
        nodes.extend(leaf(name,ordinal,digest) for name in sorted(set(names)))
    modes = ['eager','eager-same-steps','paced-direct']
    measurements = {m:[] for m in modes}
    for r in range(rounds):
        for mode in modes[r%3:]+modes[:r%3]:
            measurements[mode].append(trial(mode,nodes))
    for eager, paced in zip(measurements['eager'],measurements['eager-same-steps'],strict=True):
        assert eager['last_digest'] == paced['last_digest']
    sampled = {m:{k:median(v[k] for v in values) for k in ('total_cpu_ns','max_cpu_ns','p99_cpu_ns','p999_cpu_ns')}
               for m,values in measurements.items()}
    return dict(case=case,n=len(nodes),rounds=rounds,cpu=next(iter(os.sched_getaffinity(0))),
                python=platform.python_version(),machine=platform.machine(),cyclic_gc=gc.isenabled(),
                scope='warm original normalized leaves; Python CPU; excludes original mapper, source seals and queries',
                samples=measurements,median=sampled)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cases',nargs='+')
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--no-cyclic-gc',action='store_true')
    opts = parser.parse_args()
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    if opts.no_cyclic_gc:
        gc.disable()
    out = Path('tmp/entropy-ready-catalog-2026-11-25')
    out.mkdir(parents=True,exist_ok=True)
    for case in opts.cases:
        report = run(case,opts.rounds)
        suffix = '-cpu-no-cyclic-gc.json' if opts.no_cyclic_gc else '-cpu.json'
        (out/(case+suffix)).write_text(json.dumps(report,indent=2)+'\n')
        print(case,report['median'],flush=True)
