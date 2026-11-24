"""Price one issuer preparation and subsequent unrelated cold clients with identical trust and codec treatment."""

import argparse
import json
import os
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
from paired_first_reader import PreparedSource
from packed_digit_runs import require


def check(case,n):
    cpus=sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpus[{144:0,189:1,464:2}[n]%len(cpus)]})
    data,_,_=current(case,n)
    _,_,wasm,driver,notes=public(case)
    start=perf_counter()
    archive=Archive(keep_payloads=False)
    for body in data.raw[:n]:
        archive.append(body)
    source=PreparedSource(data,raw_archive=archive)
    setup=perf_counter()-start
    result={}
    previous=json.loads((AREA/(case+str(n)+'-first-portfolio.json')).read_text())
    for name in ('standard','mixed','split'):
        qs=workload(data,name)
        expected=answer_hash(tuple(wanted(data,qs))).hex().encode()
        timings={'native':[],'planned':[]}
        sizes={}
        for rep in range(3):
            for method in (('native','planned') if rep%2==0 else ('planned','native')):
                before=perf_counter()
                if method=='native':
                    packet=source.native(qs);winner='native'
                else:
                    packet,winner,_=source.first(qs,pair=(1,data.sources['ordinary'][1].index),allow_replay=True)
                timings[method].append(perf_counter()-before)
                sizes[method]=len(packet)
                if rep==0:
                    require(isolated(data,notes,(driver,wasm),qs,packet)==expected,'different independent original input')
                    if method=='planned':
                        won=winner
        require(sizes['planned']<=sizes['native'],'regressed against the same prepared native route')
        result[name]=dict(selected=won,bytes=sizes,previous_full_search=previous[name]['bytes'],
                          previous_stock=previous[name]['stock_same_codec'],wall={k:median(v) for k,v in timings.items()})
        print(case,n,name,result[name],flush=True)
    (AREA/(case+str(n)+'-prepared.json')).write_text(json.dumps(dict(prepare_wall=setup,
        source_frame_bytes=len(source.prefix),prepacked_full_replay_bytes=len(source.replay),queries=result),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int)
    a=p.parse_args()
    check(a.case,a.n)
