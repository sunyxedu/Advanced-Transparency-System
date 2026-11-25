"""Compare ordered-run scheduling, naïve native rows and a simultaneous root on identical true state changes."""

import argparse
from collections import Counter
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns

from backward_radix_batch_sweep import SweepWriter,verify_sweep
from backward_radix_frame import assignments
from backward_radix_frame_wire import unpack as unpack_hints
from backward_radix_rows import POST_EMPTY,Writer,body_hash,digit_layout
from batch_spine_history import History
from bench_backward_radix_updates import OUT as OLD,records,unwrap
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from packed_digit_runs import require


OUT=Path('tmp/batch-spine-sweep-2026-11-25')


def inputs(case):
    ends,frames,pins,source=records(case)
    packets=decode((OLD/case/'radix-shared.frames').read_bytes())
    resolved=[]
    states=1;start=0
    for end,frame,scope,packet in zip(ends,frames,pins,packets,strict=True):
        f={k:[p for p,_ in v] for k,v in frame}
        h,w=decode(unwrap(packet))
        changes=assignments(states,start,end,f,unpack_hints(f,h))
        resolved.append((changes,w,scope[2],scope[3]))
        if changes:states=max(states,max(changes)+1)
        start=end
    return resolved,source


def record(mode,frames,sp_pins,profile,check):
    sentinel=body_hash(None,None,0,POST_EMPTY)
    if mode=='ordinary':
        w=Writer(profile)
        w.append(0,sentinel)
    elif mode=='spine':w=History(profile,sentinel)
    else:w=SweepWriter(profile,sentinel)
    if mode=='auditor':
        old=w.last.seq,w.last.slots,w.last.root
    nsec=hashes=total_rows=0
    heights={};work=Counter();by_epoch=[]
    for i,(changes,packet,seq,golden) in enumerate(frames):
        new={s:v for s,(_,v) in changes.items()}
        at=process_time_ns()
        if mode=='ordinary':
            prev_slots=w.last.slots
            rows=[]
            for s,v in new.items():rows.append(w.append(s,v)[0])
            used_ns=process_time_ns()-at
            require(w.last.seq==seq and w.last.root==golden,"ordinary original issuance disagrees")
            n=0
            for r in rows:
                if r.slots not in heights:
                    layout=digit_layout(r.slots,profile)
                    heights[r.slots]=len(layout),sum(b for _,b in layout)
                d,h=heights[r.slots];n+=d+2*h
                if r.slots>prev_slots:
                    a=digit_layout(prev_slots,profile);b=digit_layout(r.slots,profile)
                    n+=sum(bits for _,bits in b[len(a):]);prev_slots=r.slots
            if check:check[i]=[r.root for r in rows]
        elif mode=='sweep':
            old=w.last
            head,report=w.publish(new)
            used_ns=process_time_ns()-at
            n=sum(report.get(k,0) for k in ('directory','table','row'))
            require((head.seq,head.root)==(seq,golden),"sweep changed the original issuing root")
            if check:require(check[i]==[r.root for r in w.bank[old.seq:]],"incorrect intermediate original row")
            work.update(report)
        elif mode=='auditor':
            old,results,report=verify_sweep(*old,changes,profile,packet,return_rows=bool(check))
            used_ns=process_time_ns()-at
            require((old[0],old[2])==(seq,golden),"detached sweep failed to rederive the published root")
            if check:require([r.root for r in results]==check[i],"different detached partial release")
            n=sum(report.get(k,0) for k in ('directory','table','row'))
            work.update(report)
        else:
            head=w.publish(new)
            used_ns=process_time_ns()-at
            report=w.work[-1]
            n=sum(report.get(k,0) for k in ('table','directory','fork','branch','spine','leaf','head'))
            work.update(report)
            require(head.wire()==sp_pins[i][2],"different source-derived simultaneous scope")
        nsec+=used_ns;hashes+=n;total_rows+=len(new)
        by_epoch.append([len(new),n,used_ns])
    return dict(cpu_s=nsec/1e9,hashes=hashes,changes=total_rows,work=dict(work),release_counts=by_epoch)


def run(case,core,repeats):
    os.sched_setaffinity(0,{core})
    frames,source=inputs(case)
    sp=decode((Path('tmp/batch-spine-service-2026-11-25')/case/'heads').read_bytes())
    tapes=[None]*len(frames)
    for mode in ('ordinary','sweep','auditor','spine'):record(mode,frames,sp,1,tapes)
    rng=Random(71391)
    runs={m:[] for m in ('ordinary','sweep','auditor','spine')}
    for _ in range(repeats):
        seq=list(runs);rng.shuffle(seq)
        for mode in seq:runs[mode].append(record(mode,frames,sp,1,None))
    summary={m:{k:median(v[k] for v in vals) for k in ('cpu_s','hashes','changes')} for m,vals in runs.items()}
    save_report(OUT/case/'report.json',dict(case=case,source=source,core=core,epochs=len(frames),trials=repeats,
                medians=summary,raw=runs,all_intermediate_original_roots_checked=sum(map(len,tapes))))
    print(case,summary,flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('case');cli.add_argument('--core',type=int,required=True)
    cli.add_argument('--repeats',type=int,default=5);a=cli.parse_args();run(a.case,a.core,a.repeats)
