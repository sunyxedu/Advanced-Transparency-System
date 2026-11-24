"""Exhaust the original raw cutoff and compare a strong bounded static search to maintained two-view costs."""

import argparse
import json
from time import process_time

from all_cutoff_window_service import AllCutoffs,read
from check_causal_cochange_origin import public
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_ordered_batch_reader import AREA
from check_progressive_bi_source import cohort,isolated
from check_shared_window_service import wanted
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch
from packed_digit_runs import require


def workload(data,mode):
    if mode!='split':
        return cohort(data,mode)
    early=data.views['ordinary'][1]
    late=data.views['ordinary'][-1]
    born={k for row in data.labels[early.size:late.size] for k in row}-{k for row in data.labels[:early.size] for k in row}
    names=sorted(born)[:16]
    late_name=next(k for row in reversed(data.labels[:late.size]) for k in row)
    e=len(data.views['ordinary'])-1
    return [[e,late.size,late.raw,k,0,early.size,False,late.mapping] for k in names]+[
        [e,late.size,late.raw,late_name,late.size-1,late.size,False,late.mapping]]


def check(case,n):
    data,_,signed=current(case,n)
    _,trust,wasm,driver,notes=public(case)
    cert=data.receipts['ordinary'].read_bytes()
    truth={}
    for mode in ('standard','mixed','split'):
        qs=workload(data,mode)
        expected=tuple(wanted(data,qs))
        base=OrderedBatch(data,qs)
        model=AllCutoffs(base,(1,base.last.index))
        t=process_time();a=model.dynamic();dt=process_time()-t
        t=process_time();b=model.bounded();bt=process_time()-t
        require(a[:2]==b[:2],'dynamic and bounded static optima differ')
        cheapest=None
        static_time=process_time()
        for h in range(n+1):
            if any(both==(None,None) and h<e for e,both in zip(model.expires,model.fees)):
                continue
            price,path=model.static(h)
            cost=price+model.fixed+base.raw.cost(h)
            if h in a[3]:
                require(cost==a[3][h],'incorrect actual cutoff curve')
            if cheapest is None or (cost,h)<cheapest:
                cheapest=cost,h
        st=process_time()-static_time
        require(cheapest==a[:2],'optimal source change between candidate events')
        # A bad original map or purported latest position must not be rescued by switching views.
        program=model.message(*a[:3])
        require(read(data.sources['ordinary'],trust,(driver,wasm),qs,program)==expected,
                'genuine historical response differs from original record history')
        program2=model.message(*b[:3])
        require(read(data.sources['ordinary'],trust,(driver,wasm),qs,program2)==expected,
                'static plan returned different original records')
        packet,codec=best_transport([b'PBcold01',cert,signed,program])
        require(isolated(data,notes,(driver,wasm),qs,packet)==answer_hash(expected).hex().encode(),'different cold response')
        bad=[list(q) for q in qs];bad[-1][2]=bytes(32)
        isolated(data,notes,(driver,wasm),bad,packet,reject=True)
        bad=[list(q) for q in qs];bad[-1][-1]=bytes(32)
        isolated(data,notes,(driver,wasm),bad,packet,reject=True)
        # The metadata can shrink while switch positions still refer to the original coordinate union.
        h_mid=next((t for t in range(1,n) if any(lo<t<hi for lo,hi in zip(model.lo,model.expires))),None)
        if h_mid is not None:
            fee,path=model.static(h_mid);fee+=model.fixed+base.raw.cost(h_mid)
            require(read(data.sources['ordinary'],trust,(driver,wasm),qs,model.message(fee,h_mid,path))==expected,
                    'failed inside a partially replayed atom')
        truth[mode]=dict(cost=a[0],h=a[1],arms=[a[2].count(side) for side in (0,1,None)],cells=len(model.expires),
            coordinates=model.points[-1],original_dates=n+1,expiry_points=len(model.candidates),inspected=len(b[3]),cold=len(packet),
            codec=codec,dynamic_cpu=dt,bounded_cpu=bt,repeated_cpu=st,answers=answer_hash(expected).hex())
        print(case,n,mode,truth[mode],flush=True)
    AREA.mkdir(parents=True,exist_ok=True)
    (AREA/(case+str(n)+'-all-cuts.json')).write_text(json.dumps(truth,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('n',type=int)
    a=p.parse_args()
    check(a.case,a.n)
