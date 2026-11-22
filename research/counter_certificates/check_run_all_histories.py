"""Read every archived application query under real run-coordinate and prior native source receipts."""

import argparse
from hashlib import sha256
import json

from alphabetic_source import compact_claim
from check_run_large_queries import distinct_routes
from check_run_source_proof import inputs,ROOT,APPROVED
from check_signed_projection import load
import external_prefix_caps as caps
from native_crossover_reader import carriage
import run_position_source as runs
import shared_window_codec as codec


def check(case,n,strict):
    s,m,area=inputs(case,n)
    home=area/'control/strict' if strict else area
    receipt=(home/'receipt').read_bytes()
    image=((ROOT/'strict' if strict else APPROVED)/'run_position_source.id').read_text().strip()
    gold=load(s.graph,'answers')
    prices={}
    for role in ('ordinary','grouped','raw'):
        kind='ordinary' if role=='raw' else role
        q=s.requests[kind]
        if role=='raw':q=[r[1:-1] for r in q]
        p=runs.build(s,m,role,q)
        refs=compact_claim(kind,s.sources[kind],[] if role=='raw' else q)
        a,b,_=carriage([b'QXruns02' if strict else b'QXruns01',receipt,s.signature,[refs,p]])
        outputs=[]
        for tag,w in [('sw',a),('brotli11',b)]:
            from check_extension_crossover import brotli_bytes
            fields=codec.decode(w) if tag=='sw' else caps.decode(brotli_bytes(w[4:],compress=False))
            _,cert,link,(prior,body)=fields
            with distinct_routes():
                result,work=runs.cold(role,s.trust,image,s.images[kind],s.host,s.notes,q,
                    caps.encode([cert,prior,caps.decode(link)]),body,expected_tag=b'RCclaim2' if strict else b'RCclaim1')
            assert len(result)==len(gold)
            assert all(sha256(caps.encode(row)).digest()==h for row,h in zip(result,gold,strict=True))
            outputs.append(sum(len(row) for row in result))
        assert outputs[0]==outputs[1]
        prices[role]=dict(queries=len(q),original_answers=outputs[0],distinct_raw_openings=work['raw_openings'],
                          checked_source=image,standard=len(a),brotli11=len(b),verified_expected_digest=sha256(caps.encode(gold)).hexdigest())
        print(role,prices[role],flush=True)
    (home/'all-histories.json').write_text(json.dumps(prices,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int);p.add_argument('--strict',action='store_true')
    args=p.parse_args();check(args.case,args.n,args.strict)
