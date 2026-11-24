"""Measure joint routing on original windows and independently re-open a cold transport packet."""

import argparse
from hashlib import sha256
from itertools import combinations,product
import json
from pathlib import Path
from time import process_time

from check_causal_cochange_origin import public
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_progressive_bi_source import cohort,isolated
from check_shared_window_service import wanted
from ct_balance_log import route
from dual_native_cut import flow_schedule
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch,read
from packed_digit_runs import require
from term_interval_portfolio import optimum,price

AREA=Path('tmp/shared-native-query-cut-2026-11-24')


def check(case,n):
    s,_,signed=current(case,n)
    _,trust,wasm,driver,notes=public(case)
    source=s.sources['ordinary']
    cert=s.receipts['ordinary'].read_bytes()
    out={}
    for mode in ('standard','mixed'):
        qs=cohort(s,mode)
        truth=tuple(wanted(s,qs))
        timer=process_time()
        batch=OrderedBatch(s,qs)
        init=process_time()-timer
        end=batch.last.index
        menu=range(1,end+1)
        cutoffs={0,n,*[s.views['ordinary'][e].size for e in menu]}
        cutoffs.update(q[2] for q in batch.qs)
        candidates=[]
        selected=None
        start=process_time()
        for pair in combinations(menu,2):
            for h in sorted(cutoffs):
                plan=batch.plan(pair,h)
                if plan is None:
                    continue
                (size,runs,assign,_),active,trees,periods=plan
                candidates.append([size,pair,h])
                baseline=sum(t.weight for side in periods for t in side.values())+len(active)*3+32
                fees=[tuple(0 if seg[2]<=s.views['ordinary'][e].size else baseline for e in pair) for seg in active]
                if len(active)<=8:
                    brute=min(price(x,*periods,fees=fees) for x in product((0,1),repeat=len(active)))
                    assert brute==optimum(len(active),*periods,fees=fees).cost
                if h==0 and pair[-1]==end:
                    flow,_=flow_schedule(len(active),*periods,fees)
                    assert flow==optimum(len(active),*periods,fees=fees).cost
                if selected is None or size<selected[0]:
                    selected=size,pair,h,plan
        search=process_time()-start
        size,pair,h,prepared=selected
        actual=batch.message(pair,h,prepared)
        require(read(source,trust,(driver,wasm),qs,actual)==truth,'different original raw history')
        packet,codec=best_transport([b'PBcold01',cert,signed,actual])
        require(isolated(s,notes,(driver,wasm),qs,packet)==answer_hash(truth).hex().encode(),'different isolated response')
        bq=[list(q) for q in qs]
        bq[-1][-1]=bytes(32)
        isolated(s,notes,(driver,wasm),bq,packet,reject=True)
        # Reprice the genuine candidates after whole-message compression for the two best fixed-price pairs.
        # Only an exhaustive whole-codec search would establish the best possible transported size.
        physical=[]
        for p in dict.fromkeys(tuple(x[1]) for x in sorted(candidates)):
            opts=[min((v,hi) for v,pair_,hi in candidates if tuple(pair_)==p)]
            for _,hi in opts:
                program=batch.message(p,hi)
                candidate,enc=best_transport([b'PBcold01',cert,signed,program])
                physical.append((len(candidate),p,hi,enc))
            if len(physical)==3:
                break
        stats=dict(questions=len(qs),output_positions=len(batch.pool),physical_candidates=physical,calendar_candidates=len(candidates),
                   header_sha256=sha256(cert).hexdigest(),answer_sha256=answer_hash(truth).hex(),h=h,pair=pair,
                   active=len(prepared[1]),assigned_first=prepared[0][2].count(0),runs=prepared[0][1],
                   body_bytes=size,cold_bytes=len(packet),codec=codec,prepare_cpu=init,all_pairs_cpu=search)
        out[mode]=stats
        print(case,n,mode,h,pair,size,len(packet),prepared[0][2].count(0),len(prepared[1]),flush=True)
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/(case+str(n)+'.json')).write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('n',type=int)
    args=p.parse_args()
    check(args.case,args.n)
