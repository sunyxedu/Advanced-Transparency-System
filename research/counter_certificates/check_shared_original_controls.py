"""Check the full historical cohorts against exact ordinary directory and public-calendar original-genesis transports."""

import argparse
from hashlib import sha256
import json

from check_extended_source_queries import native
from check_extension_crossover import brotli_bytes
from check_native_crossover import make_direct
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT,obtain
import external_prefix_caps as caps
from native_crossover_reader import carriage
import rank_batch_service as indexed
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions


def run(case,n):
    s=obtain(case,n);folder=ROOT/(case+str(n))
    q=read_questions(codec.decode((folder/'mixed-ordinary/all-request').read_bytes()))
    gold=caps.decode((folder/'mixed-ordinary/all-answers').read_bytes())
    area=folder/'full-original-controls';area.mkdir(parents=True,exist_ok=True)
    calendar=[v.size for v in s.views['ordinary'][1:]];records={}
    def compare(ans):
        assert [sha256(caps.encode(a)).digest() for a in ans]==gold
    for encoding,path in make_direct(s,area).items():
        wire=path.read_bytes()
        payload=(genesis.TAG+wire[3:4]+brotli_bytes(wire[4:],compress=False) if wire.startswith(b'GRB') else wire)
        ans,cost=genesis.read(s.trust,'ordinary',calendar,q,payload,s.reader,s.wasm,s.notes,transport_batch=256)
        compare(ans)
        records['original-genesis-'+encoding]=dict(bytes=len(wire),response_sha256=sha256(wire).hexdigest(),work=cost)
    with distinct_routes():obj=native(s,'ordinary',q)
    z,b,_=carriage(obj)
    for fmt,wire in [('sw',z),('br11',b)]:
        (area/('original-directory.'+fmt)).write_bytes(wire)
        tag,cert,sig,body=(caps.decode(brotli_bytes(wire[4:],compress=False)) if wire.startswith(b'QXbr') else codec.decode(wire))
        assert tag==b'RBcold01'
        with distinct_routes():ans,work=indexed.cold(s.trust,s.images['ordinary'],s.host,s.notes,q,caps.encode([tag,cert,caps.decode(sig),body]))
        compare(ans)
        records['original-directory-'+fmt]=dict(bytes=len(wire),response_sha256=sha256(wire).hexdigest())
    result=dict(queries=len(q),original_calendar=calendar,answer_vector_sha256=sha256(caps.encode(gold)).hexdigest(),
                genesis_calendar_condition='the declared original issuance sizes are public receiver inputs; the prover cannot select them',controls=records)
    (area/'checked.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,{k:v['bytes'] for k,v in records.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
