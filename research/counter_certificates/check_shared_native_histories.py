"""Measure original-only history reconstruction at authentic historical native issuances with zero extra source certificates."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_alphabetic_menu_large import sha_meter
from check_extended_source_queries import questions
from check_run_large_queries import distinct_routes
from check_shared_window_service import open128,wanted
import external_prefix_caps as caps
from measure_run_source_controls import large_source
from native_crossover_reader import carriage
from original_extension_indexes import build_case
from shared_window_service import read_questions
import shared_native_histories as histories
import shared_window_codec as codec


ROOT=Path('tmp/shared-successor-facts-2026-11-22')
DATA=Path('tmp/go-scaled-direct-2026-11-22')


def querysets(s,case,n):
    if n==49152:return {k:(read_questions(codec.decode((DATA/k/'request').read_bytes())),caps.decode((DATA/k/'golden').read_bytes()))
                        for k in ('certified-128-dense','previous-210','mixed-256','tip-single')}
    chosen={'sparse':questions(s,'ordinary',False),'popular':questions(s,'ordinary',True),'all':s.requests['ordinary']}
    return {k:(q,[sha256(caps.encode(v)).digest() for v in wanted(s,q)]) for k,q in chosen.items()}


def obtain(case,n):
    return large_source() if n==49152 else open128(case) if n==128 else build_case(case,n)


def run(case,n):
    s=obtain(case,n);tasks=querysets(s,case,n);positions=histories.key_positions(s.labels)
    data={}
    area=ROOT/(case+str(n))/'native';area.mkdir(parents=True,exist_ok=True)
    for name,(q,gold) in tasks.items():
        costs={};seen={}
        for mode in ('per-key','common','terminal'):
            p,stats=histories.build(s,q,mode,all_positions=positions)
            wire,options=codec.encode(p);h=sha256(wire).hexdigest()
            if h in seen:costs[mode]=dict(same_as=seen[h]);continue
            seen[h]=mode
            (area/(name+'-'+mode+'.warm')).write_bytes(wire)
            with distinct_routes(),sha_meter() as meter:
                ans=histories.read(s.sources['ordinary'],q,codec.decode(wire))
            assert [sha256(caps.encode(a)).digest() for a in ans]==gold
            item=dict(**stats,warm=len(wire),sha_blocks=meter['blocks'],sha256=h)
            if n!=49152:
                z,b,_=carriage([b'QXfullB1',s.receipts['ordinary'].read_bytes(),s.signature,p])
                for enc,full in [('sw',z),('br',b)]:
                    (area/(name+'-'+mode+'.'+enc)).write_bytes(full)
                item.update(standard=len(z),brotli11=len(b),cold=min(len(z),len(b)))
            costs[mode]=item
        data[name]=costs
        print(case,n,name,{k:(v.get('warm'),v.get('cold'),v.get('additional_hashes'),v.get('calendar_hint_bytes'))for k,v in costs.items()},flush=True)
    (area/'checked.json').write_text(json.dumps(data,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
