"""Test a real sender-side replay cutoff certificate against every serialized native alternative."""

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
from packed_digit_runs import require
from paired_first_reader import PreparedSource


def check(case,n):
    cpus=sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpus[{144:0,189:1,464:2}[n]%len(cpus)]})
    data,_,_=current(case,n)
    _,_,wasm,driver,notes=public(case)
    bank=Archive(keep_payloads=False)
    for raw in data.raw[:n]:
        bank.append(raw)
    src=PreparedSource(data,raw_archive=bank)
    result={}
    prior=json.loads((AREA/(case+str(n)+'-first-portfolio.json')).read_text())
    for tag in ('standard','mixed','split'):
        qs=workload(data,tag)
        pair=(1,data.sources['ordinary'][1].index)
        truth=answer_hash(tuple(wanted(data,qs))).hex().encode()
        costs={False:[],True:[]}
        for i in range(3):
            outputs={}
            for exhaustive in ((False,True) if i%2==0 else (True,False)):
                t=perf_counter()
                res=src.priced_first(qs,pair=pair,allow_replay=True,check_all=exhaustive)
                costs[exhaustive].append(perf_counter()-t)
                outputs[exhaustive]=res
            quick,label,bound,subset=outputs[False]
            full,_,_,fees=outputs[True]
            require(len(quick)==len(full)==min(fees.values()),'invalid lower bound stopped on a dominated response')
        require(isolated(data,notes,(driver,wasm),qs,quick)==truth,'guarded reader changed the original answer')
        alternative=src.priced_first(qs,pair=pair,allow_replay=False)
        require(isolated(data,notes,(driver,wasm),qs,alternative[0])==truth,'native-only original answer changed')
        result[tag]=dict(chosen=label,bytes=len(quick),bound=bound,pruned=len(subset)==1,all_candidates=fees,
            strong_direct=prior[tag]['stock_same_codec'],guard_wall=median(costs[False]),all_wall=median(costs[True]),
            genuine_payload_sha256=truth.decode())
        print(case,n,tag,result[tag],flush=True)
    (AREA/(case+str(n)+'-guarded.json')).write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int)
    a=p.parse_args()
    check(a.case,a.n)
