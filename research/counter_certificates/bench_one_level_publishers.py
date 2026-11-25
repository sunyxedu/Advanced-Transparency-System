"""Interleave same-core warm chronological builds and check every native root against its original stored run."""

import argparse
from bisect import bisect_left
from collections import Counter
import gc
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns

from catalog_splice_epoch import carries
from local_cap_catalog_epoch import plan_local_merge
from check_carry_splice_source import archive_input
from check_catalog_splice_source import OUT as PRIOR
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from ordered_catalog_splice import assemble,coarsest,leaf
from packed_digit_runs import require
from posting_block_catalog import advance
from vindex_external_audit import SourceValues


OUT = Path('tmp/one-level-posting-blocks-2026-11-25')
LOCAL = Path('tmp/local-one-height-2026-11-25')


def local_minimum(peaks,leaves,split_budget=None):
    peaks = list(peaks)
    joins = 0
    for node in leaves:
        while peaks and peaks[-1].head.n == node.head.n:
            left = peaks.pop()
            cap = (left.head.n+node.head.n-1).bit_length()+1
            pieces,_ = plan_local_merge(left,node,coarsest(left,node),cap,split_budget)
            node = assemble([v for _,v in pieces])
            joins += len(pieces)-1
        peaks.append(node)
    return peaks,joins


def inputs(case):
    folder = PRIOR/case
    names,dates = archive_input(folder)
    coords = sorted((p,k) for k,ps in names.items() for p in ps)
    raw = SourceValues(folder,existing=True)
    try:
        hashes = {p:raw.subroot(p,1) for p in sorted({p for p,_ in coords})}
    finally:
        raw.close()
    leaves = [leaf(k,p,hashes[p]) for p,k in coords]
    positions = [p for p,_ in coords]
    schedule = [(t,bisect_left(positions,t)) for t in dates]
    arms = {}
    for mode in ('perfect','splice'):
        _,events = decode((folder/(mode+'.audit')).read_bytes())
        arms[mode] = [decode(v[0][0])[4:] for v in events]
    for mode,path in (('posting',OUT/case),('reused-posting',OUT/'reuse'/case),('local-cap1',LOCAL/case)):
        arms[mode] = decode((path/'authorized.cbor').read_bytes())
    require(all([(r[0],r[2]) for r in table] == schedule for table in arms.values()),'different original calendar')
    return leaves,schedule,arms


def measure(leaves,schedule,mode,expected):
    peaks,counts = [],Counter()
    start = elapsed = joins = 0
    for (_,n),(_,_,_,pins) in zip(schedule,expected,strict=True):
        fresh = leaves[start:n]
        clock = process_time_ns()
        if mode.endswith('posting'):
            peaks,delta,work = advance(peaks,counts,fresh,reuse=mode.startswith('reused'))
            counts.update(delta)
            joins += work['aligned_joins']+work['assembly_joins']
        elif mode in ('local-cap1','bounded8'):
            peaks,work = local_minimum(peaks,fresh,8 if mode == 'bounded8' else None)
            joins += work
        else:
            peaks,work = carries(peaks,fresh,mode)
            joins += work
        elapsed += process_time_ns()-clock
        roots = [v.root.head.digest for v in peaks] if mode.endswith('posting') else [v.head.digest for v in peaks]
        require(roots == pins,'warm publisher changed an actually issued root')
        start = n
    return elapsed*1e-9,joins


def bench(case,rounds,core,bounded,modes):
    leaves,schedule,arms = inputs(case)
    if bounded:
        arms['bounded8'] = decode((Path('tmp/bounded-macro-publisher-2026-11-25/8')/case/'authorized.cbor').read_bytes())
    if modes:
        require(len(modes) == len(set(modes)) and set(modes) <= arms.keys(),'unknown or duplicated comparison arm')
        arms = {k:arms[k] for k in modes}
    samples = {k:[] for k in arms}
    joins = {}
    rng = Random(9162)
    for r in range(rounds+1):
        order = list(arms)
        rng.shuffle(order)
        for k in order:
            gc.collect()
            elapsed,work = measure(leaves,schedule,k,arms[k])
            require(joins.setdefault(k,work) == work,'non-deterministic hash work')
            if r:
                samples[k].append(elapsed)
    report = dict(case=case,occurrences=len(leaves),true_publications=len(schedule),rounds=rounds,cpu=core,
                  native_joins=joins,median_cpu_s={k:median(v) for k,v in samples.items()},samples=samples)
    file = 'paired-bounded-publisher.json' if bounded else 'paired-publisher.json'
    if modes:
        file = 'paired-'+'-'.join(modes)+'.json'
    save_report(OUT/case/file,report)
    print(case,joins,report['median_cpu_s'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+')
    cli.add_argument('--rounds',type=int,default=5)
    cli.add_argument('--with-bounded',action='store_true')
    cli.add_argument('--modes',nargs='+',choices=['perfect','splice','posting','reused-posting','local-cap1','bounded8'])
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    args = cli.parse_args()
    require(args.core in os.sched_getaffinity(0) and args.rounds >= 1,'invalid CPU or round count')
    os.sched_setaffinity(0,{args.core})
    for case in args.cases:
        bench(case,args.rounds,args.core,args.with_bounded or 'bounded8' in (args.modes or ()),args.modes)
