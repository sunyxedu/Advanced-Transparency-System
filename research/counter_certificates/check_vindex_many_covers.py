"""Exercise arbitrary historical page choices with the unmodified VIndex server and client primitives."""

import argparse
from base64 import b64decode,b64encode
from bisect import bisect_left
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
from random import Random
from subprocess import run
from tempfile import TemporaryDirectory

from check_named_prefix_patricia import inputs
from check_shared_window_genesis import config
from check_vindex_external_audit import AREA as ORIGINAL
from check_vindex_numeric_windows import build,select
from packed_digit_runs import require
from vindex_external_audit import ExternalAudit
from vindex_history import Page,fold
from vindex_numeric_windows import numeric_endpoint
from vindex_page_cover import minimum as tree_minimum,named_price,offers
from vindex_linear_cover import minimum,AppendMin

AREA=Path('tmp/many-vindex-pages-2026-11-24')


def synthetic():
    rng=Random(5793)
    for n in (1,3,59,257,1025):
        m=AppendMin(n)
        for i in range(n):
            m.append(rng.randrange(21))
            for l in (0,rng.randrange(i+1),i):
                assert m.argmin(l,i+1)==min(range(l,i+1),key=m.values.__getitem__)
    tests=shared=0
    for _ in range(230):
        n=rng.randrange(5,15)
        cuts=sorted({n,*rng.sample(range(1,n),min(4,n-1))})
        entries=sorted(rng.sample(range(n),rng.randrange(n+1)))
        limit=rng.randrange(1,5)
        states=[]
        for cut in cuts:
            k=bisect_left(entries,cut)
            pages=[]
            while k:
                ps=tuple(entries[max(0,k-limit):k])
                pages.append((bytes([k])+bytes(ps),ps[0]))
                k=max(0,k-limit)
            states.append((cut,b'keys'+bytes([cut]),pages))
        req=[tuple(sorted((rng.randrange(n+1),rng.randrange(n+1)))) for _ in range(4)]
        items=offers(states)
        options=[[None]+[s for s in items if s.view==i] for i in range(len(states))]
        for whole in (False,True):
            cost,chosen=minimum(req,items,whole=whole)
            require(named_price(states,chosen)==cost==tree_minimum(req,items,whole=whole)[0],
                    'linear interval optimizer or shared-response fee differs')
            oracle=None
            for selection in product(*options):
                selected=tuple(o for o in selection if o is not None)
                if whole:
                    valid=all(lo==hi or any(o.low<=lo and hi<=o.high for o in selected) for lo,hi in req)
                else:
                    valid=all(any(o.low<=p<o.high for o in selected) for lo,hi in req for p in range(lo,hi))
                if valid:
                    fee=named_price(states,selected)
                    shared+=fee<sum(o.cost for o in selected)
                    oracle=fee if oracle is None else min(oracle,fee)
            require(oracle==cost,'interval optimum differs from cached full-response optimum')
            tests+=1
    print(tests,'exhaustive shared-chain optima;',shared,'possible selections reused actual page bytes')


def check(case,exe):
    n={'go':49152,'sabre':8192}[case]
    raw,labels,_,sample,_,_=inputs(case,n)
    path=ORIGINAL/(case+str(n))
    calendar=[0,*json.loads((path/'calendar').read_text())]
    public={v['End']:v for v in map(json.loads,(path/'upstream.jsonl').read_text().splitlines())}
    cuts=sorted({min((v for v in calendar if v>=n*i//8),default=n) for i in range(1,9)})
    old=min((t for t in cuts if t>=n//2),default=n)
    positions=defaultdict(list)
    for p,ns in enumerate(labels):
        for k in set(ns):
            positions[k.decode()].append(p)
    base,names=select(positions,(old,n))
    archive=ExternalAudit(path/'dated',existing=True)
    frames=[];start=0
    try:
        for cut in cuts:
            e=calendar.index(cut)
            _,m=archive.root(e)
            require(public[cut]['Map']==m.hex() and public[cut]['Raw']==sample.tree.at(cut).root.hex(),
                    'different independently reconstructed roots')
            entries=[]
            for k in names:
                end=numeric_endpoint(archive,e,k.encode())
                entries.append(dict(Key=k,Endpoint=end.decode(),Windows=True))
            frames.append(dict(Rows=[b64encode(v).decode() for v in raw[start:cut]],Queries=entries,
                               Map=m.hex(),Raw=sample.tree.at(cut).root.hex()))
            start=cut
        with TemporaryDirectory(dir=AREA) as temp:
            cfg=dict(Origin='sum.golang.org' if case=='go' else 'sabre',Frames=frames)
            completed=run([exe,config(case)[3],temp],input=json.dumps(cfg).encode(),capture_output=True)
            require(completed.returncode==0,completed.stderr.decode(errors='replace'))
        observations=json.loads(completed.stdout)
        received=defaultdict(list);decoded={}
        for result,cut in zip(observations,cuts,strict=True):
            require(result['Raw']==sample.tree.at(cut).root.hex() and result['Map']==public[cut]['Map'],
                    'upstream source roots changed')
            for k,body in result['Windows'].items():
                root=archive.lookup(calendar.index(cut),k.encode())[0]
                stack=[];before=cut;index=[]
                for v in body['Pages'] or []:
                    literal=b64decode(v,validate=True)
                    page=Page.parse(literal,0,before)
                    require(fold(page.frontier(page.end)[0])==root,'wrong expected native page root')
                    stack.append((literal,page.positions[0]))
                    index.append(page.positions)
                    before=page.positions[0]
                    root=fold(page.peaks) if page.preceding else None
                require(root is None,'incomplete original values chain')
                received[k].append((cut,b64decode(body['Keys'],validate=True),stack))
                decoded[cut,k]=index
    finally:
        archive.close()
    rng=Random(6217)
    extra=[(k,max(0,t-rng.randrange(4,61)),t) for k in names for t in cuts]
    basic=[(w.key,w.lo,w.hi) for w in base]
    results={}
    for group,requests in [('original',basic),('across-dates',extra)]:
        perkey=defaultdict(list)
        for key,lo,hi in requests:
            perkey[key].append((lo,hi))
        for whole in (False,True):
            selected_views=set();total=late=best_pair=0;offers_count=0
            for k,ws in perkey.items():
                states=received[k]
                all_items=offers(states)
                offers_count+=len(all_items)
                cost,plan=minimum(ws,all_items,whole=whole)
                require(cost==named_price(states,plan),'incomplete accounting of shared pages')
                total+=cost
                chosen=set()
                for o in plan:
                    selected_views.add(cuts[o.view])
                    for ps in decoded[cuts[o.view],k][:o.pages]:
                        chosen.update(ps)
                for lo,hi in ws:
                    require(sorted(p for p in chosen if lo<=p<hi)==[p for p in positions[k] if lo<=p<hi],
                            'page intervals missed an authenticated original result')
                late+=minimum(ws,[o for o in all_items if o.view==len(cuts)-1],whole=whole)[0]
                best_pair+=minimum(ws,[o for o in all_items if cuts[o.view] in (old,n)],whole=whole)[0]
            results[group+('/whole' if whole else '/split')]=dict(bytes=total,late=late,two_reference=best_pair,
                native_states=sorted(selected_views),requests=len(requests),offers=offers_count)
            print(case,group,whole,results[group+('/whole' if whole else '/split')],flush=True)
    (AREA/(case+'-verified.json')).write_text(json.dumps(dict(cuts=cuts,results=results,
        operator_size=sample.signed_size,raw_root=sample.tree.at(n).root.hex(),
        output_policy='locally signed VIndex test checkpoints; unmodified client; genuine signed input'),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','oracle'))
    args=p.parse_args()
    AREA.mkdir(exist_ok=True,parents=True)
    if args.case=='oracle':
        synthetic()
    else:
        check(args.case,build(AREA/('build-'+args.case)))
