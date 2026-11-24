"""Verify the size-selected BI first-read entry point and compare like-for-like source transport prices."""

import argparse
import json
import os
from resource import RUSAGE_CHILDREN,getrusage
from statistics import median
from time import perf_counter

from check_all_cutoff_window_service import workload
from check_causal_cochange_origin import public
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_ordered_batch_reader import AREA
from check_progressive_bi_source import isolated
from check_shared_window_service import wanted
from historical_raw_prices import Archive
from paired_first_reader import make_first
from packed_digit_runs import require
from progressive_bi_source import cold_read


def check(case,n):
    cpus=sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpus[({144:0,189:1,464:2}[n])%len(cpus)]})
    data,_,signed=current(case,n)
    _,trust,wasm,driver,notes=public(case)
    source=data.sources['ordinary']
    pair=(1,source[1].index)
    bank=Archive(keep_payloads=False)
    for row in data.raw[:n]:
        bank.append(row)
    result={}
    for mode in ('standard','mixed','split'):
        qs=workload(data,mode)
        expected=tuple(wanted(data,qs))
        start=perf_counter()
        candidates={}
        pkt,winner,fees=make_first(data,qs,pair=pair,raw_archive=bank,allow_replay=True,capture=candidates)
        prepare=perf_counter()-start
        got=cold_read(trust,data.images['ordinary'],data.host,notes,(driver,wasm),qs,pkt)
        require(got==expected and isolated(data,notes,(driver,wasm),qs,pkt)==answer_hash(expected).hex().encode(),
                'complete original-native first packet returned a different answer')
        require(len(pkt)==min(min(p['whole'],p['source_separated']) for p in fees.values()),'missed priced candidate')
        profile={}
        expected_hash=answer_hash(expected).hex().encode()
        choices=list(dict.fromkeys((winner,'native','earliest-joint','ordered','original-rank',
                                   min((k for k in fees if k.startswith('replay-')),key=lambda k:len(candidates[k])))))
        for repeat in range(3):
            for key in (choices if repeat%2==0 else reversed(choices)):
                before=getrusage(RUSAGE_CHILDREN);wall=perf_counter()
                ans=isolated(data,notes,(driver,wasm),qs,candidates[key])
                elapsed=perf_counter()-wall;after=getrusage(RUSAGE_CHILDREN)
                require(ans==expected_hash,'isolated comparative reader returned another historical answer')
                profile.setdefault(key,[]).append((elapsed,after.ru_utime-before.ru_utime+after.ru_stime-before.ru_stime))
        timings={k:dict(wall=median(x[0] for x in vs),cpu=median(x[1] for x in vs)) for k,vs in profile.items()}
        actual=fees[winner]
        result[mode]=dict(selected=winner,bytes=len(pkt),stock_same_codec=min(fees['native']['whole'],fees['native']['source_separated']),
                    encoder_wall=prepare,cold_readers=timings,
                    transport='joint' if actual['whole']==len(pkt) else 'separate',fees=fees,
                    queries=len(qs),answers=answer_hash(expected).hex())
        print(case,n,mode,winner,len(pkt),result[mode]['stock_same_codec'],round(timings[winner]['cpu'],3),flush=True)
    AREA.mkdir(parents=True,exist_ok=True)
    (AREA/(case+str(n)+'-first-portfolio.json')).write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('n',type=int)
    a=p.parse_args()
    check(a.case,a.n)
