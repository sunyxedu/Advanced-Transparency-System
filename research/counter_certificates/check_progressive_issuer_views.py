"""Exercise adaptive source/view acquisition, including the earliest feasible native checkpoint, in a cold verifier."""

import argparse
from hashlib import sha256
import json

from check_causal_cochange_origin import public
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_progressive_bi_source import AREA,cohort,isolated
from check_shared_window_service import wanted
from multihead_repair_receiver import best_transport
from packed_digit_runs import require
from progressive_issuer_views import HistoricalBatch,read


def check(case,n):
    s,_,signed=current(case,n)
    source=s.sources['ordinary']
    _,trust,wasm,driver,notes=public(case)
    cert=s.receipts['ordinary'].read_bytes()
    results={}
    for tag in ('standard','mixed'):
        qs=cohort(s,tag)
        truth=tuple(wanted(s,qs))
        result={}
        for mode in ('whole','record'):
            b=HistoricalBatch(s,qs,raw_model=mode)
            flags=((False,False),(True,False),(True,True))
            values={}
            for joint,early in flags:
                raw=b.message(joint_keys=joint,earliest=early)
                require(read(source,trust,(driver,wasm),qs,raw)==truth,'multi-view window differs from original records')
                envelope=[b'PBcold01',cert,signed,raw]
                packet,codec=best_transport(envelope)
                values[f'joint={int(joint)},earliest={int(early)}']=[len(raw),len(packet),codec]
                if joint and not early:
                    require(isolated(s,notes,(driver,wasm),qs,packet)==answer_hash(truth).hex().encode(),
                            'isolated historical view reader differs')
                    bad=[list(q) for q in qs]
                    bad[-1][-1]=bytes(32)
                    isolated(s,notes,(driver,wasm),bad,packet,reject=True)
            result[mode]=dict(h=b.h,views=[e for i,e in enumerate(b.menu) if b.mask>>i&1],
                              fees=values,raw_prefix_tariff=b.raw.cost(b.h),full_raw_tariff=b.raw.cost(n))
            print(case,n,tag,mode,b.h,result[mode]['views'],values,flush=True)
        results[tag]=result
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/(case+str(n)+'-views.json')).write_text(json.dumps(results,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('n',type=int)
    a=parser.parse_args()
    check(a.case,a.n)
