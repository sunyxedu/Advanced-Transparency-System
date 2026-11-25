"""Interleaved, same-core timings for issuing the old-root update proof and independently applying it."""

import argparse
import gc
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns

import adaptive_incidence as adaptive
from bench_incidence_directory import OUT,source_batches
from check_catalog_splice_source import collect
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from grouped_incidence_avl import GENESIS as ORIGINAL_EMPTY
from grouped_incidence_neighbors import epoch as ordered
import incidence_directory as banks
from packed_digit_runs import require


GROUP = Path('tmp/grouped-incidence-avl-2026-11-25/neighbors')


def measure(mode,frames,golden):
    if mode == 'avl':
        writer = None
        pin,tree = ORIGINAL_EMPTY,None
    elif mode.startswith('adaptive-'):
        ratio = int(mode.split('-')[-1])
        writer,pin = adaptive.Publisher(ratio),adaptive.GENESIS
    else:
        writer,pin = banks.Publisher(mode),banks.GENESIS
    pub,verify,words = [],[],0
    for i,frame in enumerate(frames):
        now = process_time_ns()
        if mode == 'avl':
            new,tree,wire,_ = ordered(pin,frame,old=tree,stage=i+1)
        else:
            snap,wire,_ = writer.append(frame)
            new = snap.pin
        pub.append((process_time_ns()-now)*1e-9)
        now = process_time_ns()
        if mode == 'avl':
            checked,_,_,_ = ordered(pin,frame,wire=wire)
        elif mode.startswith('adaptive-'):
            checked,_,_,_ = adaptive.epoch(pin,frame,ratio,wire=wire)
        else:
            checked,_ = banks.check_update(pin,frame,mode,wire)
        verify.append((process_time_ns()-now)*1e-9)
        require(new == checked and list(new.fields()) == golden[i],'different real output in matched timing')
        pin = checked
        words += len(wire)
    return dict(issuer_s=sum(pub),audit_s=sum(verify),peak_issue_s=max(pub),peak_audit_s=max(verify),raw_proof_bytes=words)


def run(case,core,repeats):
    rows,_,dates,_,approved,_,_ = collect(case)
    frames = source_batches(rows,approved,dates)
    modes = ['avl','fixed','frequency','adaptive-1','adaptive-4']
    golden = {}
    for m in modes:
        p = GROUP/case/'pins' if m == 'avl' else OUT/case/(m+'.pins')
        golden[m] = decode(p.read_bytes())
    require(all(len(g)==len(frames) for g in golden.values()),'different original publication schedule')
    runs = {m:[] for m in modes}
    rng = Random(1125)
    for r in range(repeats+1):
        rng.shuffle(modes)
        for mode in modes:
            gc.collect()
            stats = measure(mode,frames,golden[mode])
            if r:
                runs[mode].append(stats)
    result = dict(core=core,epochs=len(frames),trials=repeats,samples=runs,
                  medians={m:{k:median(r[k] for r in seq) for k in seq[0]} for m,seq in runs.items()})
    save_report(OUT/case/'writer-times.json',result)
    print(case,[(m,round(d['issuer_s'],4),round(d['audit_s'],4)) for m,d in result['medians'].items()],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+')
    cli.add_argument('--core',type=int,required=True)
    cli.add_argument('--repeats',type=int,default=5)
    a=cli.parse_args()
    require(a.core in os.sched_getaffinity(0) and a.repeats > 0,'invalid core or repeats')
    os.sched_setaffinity(0,{a.core})
    for case in a.cases:
        run(case,a.core,a.repeats)
