"""Check coordinate-optimal original proofs against unrestricted binary routes and real cold readers."""

import argparse
from itertools import combinations,product
import json
from pathlib import Path
from random import Random

from check_causal_cochange_origin import public
from check_lifetime_fused_source import current
from check_lifetime_transpose_source import answer_hash
from check_progressive_bi_source import cohort,isolated
from check_shared_window_service import wanted
from coordinate_view_routing import coordinate_plan,message,read
from ct_semantic_index import varint
from multihead_repair_receiver import best_transport
from ordered_batch_reader import OrderedBatch
from packed_digit_runs import require
from term_interval_portfolio import Period,optimum,price

AREA=Path('tmp/shared-native-query-cut-2026-11-24')


def exhaustive():
    rng=Random(3324)
    for _ in range(220):
        n=rng.randrange(1,11)
        arms=[{},{}]
        edges={0,n}
        for side,terms in enumerate(arms):
            for j in range(rng.randrange(1,10)):
                a=rng.randrange(n);b=rng.randrange(a,n)
                terms[side,j]=Period(a,b,rng.randrange(16))
                edges.update((a,b+1))
        points=sorted(edges)
        rank={p:i for i,p in enumerate(points)}
        shrink=[{k:Period(rank[t.first],rank[t.last+1]-1,t.weight) for k,t in ts.items()} for ts in arms]
        # Fast-growing price also exercises the argument for a switch inside a constant-support cell.
        fees=[1+i//2 for i in range(n)]
        best=min(price(x,*arms,switch_at=fees) for x in product((0,1),repeat=n))
        projected=optimum(len(points)-1,*shrink,switch_at=[fees[i] for i in points[:-1]])
        assert projected.cost==best
    print('220 unrestricted original-coordinate games matched endpoint compression')


def check(case,n):
    data,_,signed=current(case,n)
    _,trust,wasm,driver,notes=public(case)
    cert=data.receipts['ordinary'].read_bytes()
    source=data.sources['ordinary']
    report={}
    for mode in ('standard','mixed'):
        qs=cohort(data,mode)
        batch=OrderedBatch(data,qs)
        truth=tuple(wanted(data,qs))
        stops=sorted({0,batch.size,*[v.size for v in data.views['ordinary']],*(q[2] for q in batch.qs)})
        best=None
        for pair in combinations(range(1,batch.last.index+1),2):
            for h in stops:
                candidate=coordinate_plan(batch,pair,h)
                if candidate is None:
                    continue
                if best is None or candidate[0]<best[0]:
                    best=candidate[0],pair,h,candidate
        size,pair,h,plan=best
        program=message(batch,pair,h,plan)
        require(read(source,trust,(driver,wasm),qs,program)==truth,'different two-view historical answer')
        packed,codec=best_transport([b'PBcold01',cert,signed,program])
        require(isolated(data,notes,(driver,wasm),qs,packed)==answer_hash(truth).hex().encode(),
                'different original answers in a clean verifier')
        # Alter the first latest claim to a position strictly past the real source.
        if batch.hints:
            x=bytearray(program)
            pos=16+2*batch.view_width
            x[pos:pos+batch.pos_width]=bytes([255])*batch.pos_width
            isolated(data,notes,(driver,wasm),qs,best_transport([b'PBcold01',cert,signed,bytes(x)])[0],reject=True)
        report[mode]=dict(size=size,cold=len(packed),codec=codec,epochs=pair,h=h,cells=plan[-1][0],
                          original_coordinates=plan[-1][1],runs=len(plan[3]),answers=answer_hash(truth).hex())
        print(case,n,mode,report[mode],flush=True)
    AREA.mkdir(parents=True,exist_ok=True)
    (AREA/(case+str(n)+'-coordinate.json')).write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre'),nargs='?')
    p.add_argument('n',type=int,nargs='?')
    a=p.parse_args()
    exhaustive()
    if a.case:
        check(a.case,a.n)
