"""Use one transferable original raw price archive across genuine BI issuances and fresh verifier sessions."""

import argparse
from hashlib import sha256
import json

from check_causal_cochange_origin import public
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_progressive_bi_source import cohort,isolated
from check_shared_window_service import wanted
from coordinate_view_routing import coordinate_plan,message
from historical_raw_prices import Archive
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch
from packed_digit_runs import require
from check_ordered_batch_reader import AREA


def check(case):
    _,trust,wasm,driver,notes=public(case)
    bank=Archive()
    sizes=(144,189) if case=='go' else (128,464)
    report=[]
    for stop in sizes:
        data,_,signed=current(case,stop)
        n=data.sources['ordinary'][1].state.size
        # The 128-data loader also contains earlier checkpoints; always use its certified endpoint here.
        require(n==stop and list(data.raw[:len(bank.rows)])==bank.rows,'different prior raw history')
        for raw in data.raw[len(bank.rows):n]:
            bank.append(raw)
        qs=cohort(data,'mixed')
        truth=tuple(wanted(data,qs))
        a=OrderedBatch(data,qs,raw_model='record',raw_archive=bank)
        b=OrderedBatch(data,qs,raw_model='record')
        for h in (0,1,n//2,n):
            require(a.raw.encode(h)==b.raw.encode(h),'incremental pricing changed original program bytes')
        pair=(1,a.last.index)
        h=data.views['ordinary'][pair[0]].size
        plan=coordinate_plan(a,pair,h)
        proof=message(a,pair,h,plan)
        require(proof==message(b,pair,h,coordinate_plan(b,pair,h)),'changed held-root historical proof')
        cert=data.receipts['ordinary'].read_bytes() if hasattr(data,'receipts') else None
        if cert:
            packet,_=best_transport([b'PBcold01',cert,signed,proof])
            require(isolated(data,notes,(driver,wasm),qs,packet)==answer_hash(truth).hex().encode(),
                    'cold verifier changed an actual raw answer')
        report.append(dict(size=n,changed_nodes=a.raw.copied,required=len(a.pool),native=plan[0],
                           genuine_root=a.raw.root.digest.hex(),answer=answer_hash(truth).hex()))
    for row in report:
        require(bank.root(row['size']).digest.hex()==row['genuine_root'],'old raw head changed after append')
    AREA.mkdir(parents=True,exist_ok=True)
    (AREA/(case+'-history-price-source.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(case,report)


if __name__=='__main__':
    import sys
    check(sys.argv[1])
