"""Validate matched joint original-payload OSlot queries after one stock seal or a clearly labelled projected source."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_alphabetic_menu_large import sha_meter
from check_extended_source_queries import questions
from check_run_large_queries import distinct_routes
from check_run_source_proof import ROOT
from check_run_source_queries import detached
from check_shared_window_service import open128,wanted
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from measure_run_source_controls import SLOT,large_source,source_manifest
from native_crossover_reader import carriage
from original_extension_indexes import build_case
import shared_window_codec as codec
from shared_window_service import pack_questions,read_questions
import slot_source_batch_control as oslot


def run(case,n):
    s=large_source() if n==49152 else open128(case) if n==128 else build_case(case,n)
    m=oslot.Material(s,source_manifest(s))
    area=ROOT/(case+str(n))/'control'
    expected=(area/'OSlot.journal').read_bytes()
    view,h,_=oslot.terms(expected,s.trust)
    assert view==m.cuts[-1] and h==m.publisher.history.root()
    cert=area/'OSlot.receipt';image=(SLOT/'online_slot_checkpoint.id').read_text().strip()
    if cert.exists():assert verified_journal(s.host,image,cert)==expected
    official=Path('tmp/go-scaled-direct-2026-11-22')
    data={}
    for kind in (('ordinary',) if n==49152 else ('ordinary','grouped')):
        prior=(area/(kind+'.journal')).read_bytes()
        a=oslot.bind(kind,s.trust,s.images[kind],prior,expected,s.signature,s.notes,[])
        cohorts=(('certified-128-dense','previous-210','mixed-256','tip-single') if n==49152 else ('rare_latest_and_absence','complete_popular'))
        data[kind]={}
        for name in cohorts:
            if n==49152:
                q=read_questions(codec.decode((official/name/'request').read_bytes()))
                gold=caps.decode((official/name/'golden').read_bytes())
            else:
                q=questions(s,kind,name=='complete_popular')
                gold=[sha256(caps.encode(ans)).digest() for ans in wanted(s,q)]
            dest=area/'slot-query'/kind/name
            dest.mkdir(parents=True,exist_ok=True)
            req=dest/'request';req.write_bytes(codec.encode(pack_questions(q))[0])
            prices={};seen={}
            for mode in ('window','latest'):
                packet,_=oslot.build(s,m,kind,q,mode)
                warm=codec.encode(packet)[0]
                with distinct_routes(),sha_meter() as costs:
                    answers,work=oslot.read(kind,a,q,codec.decode(warm))
                assert [sha256(caps.encode(row)).digest() for row in answers]==gold
                post=sha256(warm).hexdigest()
                result=dict(warm_bytes=len(warm),sha_blocks=costs['blocks'],raw_RFC_openings=work['raw_openings'])
                if cert.exists() and post not in seen:
                    z,b,_=carriage([b'QXoslot1',cert.read_bytes(),s.signature,[compact_claim(kind,s.sources[kind],q),packet]])
                    for fmt,wire in [('sw',z),('br11',b)]:
                        path=dest/(mode+'.'+fmt);path.write_bytes(wire)
                        checked=detached(case,kind,req,path)
                        assert checked.returncode==0,checked.stderr[-300:]
                        assert checked.stdout==caps.encode(answers)
                    result.update(cold=min(len(z),len(b)),standard=len(z),brotli11=len(b))
                elif post in seen:result['same_as']=seen[post]
                seen[post]=mode
                prices[mode]=result
            data[kind][name]=prices
            print(kind,name,prices,flush=True)
    result=dict(source='verified unchanged OSseal01' if cert.is_file() else 'conditional or diagnostic original source journal',
                workloads=data,records=n,genuine_receipt_bytes=cert.stat().st_size if cert.is_file() else 0)
    (area/'slot-query.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    args=p.parse_args();run(args.case,args.n)
