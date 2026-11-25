"""Matched head-only catalogue verification on independently held signatures and genuine fresh input."""

import argparse
from contextlib import ExitStack
import os
from random import Random
from statistics import median
from time import perf_counter_ns, process_time_ns

from bench_split_native_service import opened
from catalog_splice_controls import address, priority
from catalog_splice_storage import COMMON
from check_catalog_splice_source import OUT
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from issued_catalog_splice import verify as verify_issued
from single_catalog_splice import verify as verify_single
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_dated_storage import _Sections
from vindex_external_audit import SourceValues


DEFAULT = ('published-splice','published-perfect','published-patricia','published-avl','published-avl-batched')


def run(case,modes,rounds,maximum,calls,report):
    folder = OUT/case
    histories = {}
    for mode in modes:
        trust = decode((folder/(mode+'.trust')).read_bytes())
        claimed,log = decode((folder/(mode+'.audit')).read_bytes())
        require(trust == claimed,'mismatched local enrollment')
        rows = []
        prior = []
        prior_n = 0
        for (m,s),receipt in log:
            tag,k,p,policy,t,raw,n,roots = decode(m)
            require(Ed25519().verify(trust[-1],m,s) and tag == b'CAT-local-release-01' and [k,p,policy] == trust[:3],
                    'unissued original calendar')
            rows.append((prior_n,n,prior,roots,receipt))
            prior,prior_n = roots,n
        histories[mode] = rows
    reference = histories[modes[0]]
    require(all([(a,b) for a,b,*_ in table] == [(a,b) for a,b,*_ in reference]
                for table in histories.values()), 'different source slices')
    possible = [i for i,(a,b,*_) in enumerate(reference) if 0 < b-a <= maximum]
    require(possible and rounds > 0 and calls > 0, 'empty matched audit schedule')
    selected = sorted({possible[(len(possible)-1)*k//max(1,calls-1)] for k in range(calls)})
    incoming = {}
    with ExitStack() as st:
        src = opened(st,_Sections(folder/'common',(COMMON,),mapped=True,meter=False))
        raw = opened(st,SourceValues(folder,existing=True))
        for e in selected:
            lo,hi,*_ = reference[e]
            parts = []
            for i in range(lo,hi):
                k,p = src.number('keys',i),src.number('positions',i)
                a,b = src.number('offset',k),src.number('offset',k+1)
                name = src.take(src.tables['names'][0]+a,b-a)
                parts.append(leaf(name,p,raw.subroot(p,1)))
            incoming[e] = parts
    samples = {mode:[] for mode in modes}
    hashes = {}
    def batch(mode):
        total = 0
        verify = verify_single if mode.startswith('single-') else verify_issued
        for e in selected:
            # No cached, input-dependent transformation carries into a different cold audit.
            priority.cache_clear()
            address.cache_clear()
            n,_,old,expected,w = histories[mode][e]
            _,work = verify(n,old,incoming[e],w,mode,claimed=expected)
            total += work
        return total
    for mode in modes:
        hashes[mode] = batch(mode)
    rng = Random(62781)
    order = list(modes)
    for _ in range(rounds):
        rng.shuffle(order)
        for mode in order:
            begin,wall = process_time_ns(),perf_counter_ns()
            z = batch(mode)
            sample = dict(cpu_seconds=(process_time_ns()-begin)/1e9,wall_seconds=(perf_counter_ns()-wall)/1e9)
            require(z == hashes[mode],'different timed audit')
            samples[mode].append(sample)
    result = {m:dict(samples=s,median_cpu=median(x['cpu_seconds'] for x in s),joins=hashes[m]) for m,s in samples.items()}
    save_report(folder/report,
                dict(case=case,epochs=selected,eligible=len(possible),records=sum(map(len,incoming.values())),
                     repetitions=rounds,maximum_new_per_epoch=maximum,modes=result,core=sorted(os.sched_getaffinity(0))))
    print(case,len(selected),{m:round(x['median_cpu'],5) for m,x in result.items()},flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case')
    p.add_argument('--modes',nargs='+',default=DEFAULT)
    p.add_argument('--rounds',type=int,default=5)
    p.add_argument('--maximum',type=int,default=16384)
    p.add_argument('--calls',type=int,default=32)
    p.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    p.add_argument('--report',default='matched-auditor-cpu.json')
    args = p.parse_args()
    os.sched_setaffinity(0,{args.core})
    run(args.case,args.modes,args.rounds,args.maximum,args.calls,args.report)
