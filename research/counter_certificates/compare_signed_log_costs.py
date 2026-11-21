"""Independently verify matched original responses and charge both archived source contexts on the wire."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path

import binary_historical_control as binary
from check_signed_projection import load
from detached_graph_read import Trust
import external_prefix_caps as caps
from packed_digit_runs import require
import registered_rows as registered
import registered_window as windows
import group_boundary_log as groups


def compare(a):
    trust=Trust(*load(a.graph,'trust'))
    signed=load(a.graph,'signed-head')
    gr=registered.verify_source(trust,a.registry_image.read_text().strip(),[a.registry_receipt],a.host,signed,a.sumdb,
                                grouped=a.grouped,joint_births=a.joint_births)
    br=binary.verify_source(trust,a.binary_image.read_text().strip(),[a.binary_receipt],a.host,signed,a.sumdb)
    require(gr[2:]==br[2:] and (gr[1].cut.size,gr[1].cut.raw,gr[1].cut.continuation)==
            (br[1].state.size,br[1].state.raw,br[1].vm),'different final signed source')
    gi,bi=load(a.registered,'views'),load(a.ordinary,'views')
    gv=[registered.at(gr,*x) for x in gi]
    bv=[binary.at(br,*x) for x in bi]
    latest=tuple(gi[-1][1:3])
    for g,b,cert in zip(gv,bv,bi,strict=True):
        require((g.cut.size,g.cut.raw,g.cut.continuation)==(b.size,b.raw,cert[2]),'unmatched original issuance')
    gq,bq=load(a.registered,'requests'),load(a.ordinary,'requests')
    gp,bp=load(a.registered,'packets'),load(a.ordinary,'best')
    golden=load(a.graph,'answers')
    count=len(gp)
    signed_bytes=len(caps.encode(signed))
    fixed=(a.registry_receipt.stat().st_size+signed_bytes+len(caps.encode(list(latest))),
           a.binary_receipt.stat().st_size+signed_bytes)
    cold=[x*count for x in fixed]
    shared=list(fixed)
    used=set()
    classes=defaultdict(lambda:[0,0,0])
    answer_bytes=returned=0
    for rq,sq,rwire,swire,gold in zip(gq,bq,gp,bp,golden,strict=True):
        require(rq[:-1]==sq[:-1],'different original query or raw pin')
        idx=rq[0]
        r=(groups if a.grouped else windows).read(gr,latest,gv[idx],rq,rwire)
        s=binary.read_best(br,idx,bv[idx],sq,swire)
        require(r==s and sha256(caps.encode(r)).digest()==gold,'different original answer')
        payload=sum(len(row) for _,row in r)
        returned+=len(r);answer_bytes+=payload
        for key in ('all','nonvacuous' if rq[4]<rq[5] else 'vacuous',
                    'latest' if rq[6] else 'complete','positive' if r else 'empty'):
            v=classes[key];v[0]+=1;v[1]+=len(rwire);v[2]+=len(swire)
        for j,w in enumerate((rwire,swire)):
            context=len(caps.encode((gi,bi)[j][idx])) if 0<idx<len(gi)-1 else 0
            cold[j]+=len(w)+context
            shared[j]+=len(w)+(context if idx not in used else 0)
        used.add(idx)
    return dict(cases=count,returned=returned,returned_original_bytes=answer_bytes,signed_size=gr[2],
                certified_prefix=gr[1].cut.size,frames=gr[1].index,groups=classes,
                registered_then_ordinary_shared_session_bytes=shared,
                registered_then_ordinary_independent_cold_bytes=cold,
                registered_then_ordinary_receipt_bytes=[a.registry_receipt.stat().st_size,a.binary_receipt.stat().st_size])


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    for v in ('graph','registered','ordinary','registry-image','binary-image','registry-receipt','binary-receipt','host'):
        cli.add_argument('--'+v,type=Path,required=True)
    cli.add_argument('--sumdb',type=Path)
    cli.add_argument('--grouped',action='store_true')
    cli.add_argument('--joint-births',action='store_true')
    print(json.dumps(compare(cli.parse_args())))
