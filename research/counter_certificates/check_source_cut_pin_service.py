"""Compare exact retrospective membership and a shared native raw consistency frontier on the same directory query proof."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from check_derived_source_cut import unpack
from check_shared_window_service import wanted
from check_source_cut_batch import CASES,refuse,rows_from_bytes
from check_source_cut_query_service import checked,images_for,workload
from check_source_extension import pinned
import external_prefix_caps as caps
from original_extension_indexes import build_case
import shared_window_genesis_head as signed
import source_cut_pin_service as pins
from source_cut_query_service import transported


def run(case,base,root):
    n,cuts=CASES[case];s=build_case(case,n,root=root);where=base/case
    rows=rows_from_bytes((where/'rows').read_bytes());images=images_for(base,root)
    signature=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    bridge=(where/'bridge/receipt').read_bytes();result={}
    calendar={v.size for v in s.views['ordinary']}
    for group,many in (('sparse',False),('dense',True)):
        result[group]={}
        for kind in ('ordinary','grouped'):
            queries=workload(s,kind,cuts,many);expected=tuple(wanted(s,queries));body,opening,views=pins.prepare(s,kind,queries)
            prior=(where/'bridge'/kind).read_bytes();source=s.receipts[kind].read_bytes()
            known={q[1] for q in queries};eligible=[i for i,v in enumerate(rows) if v.size not in calendar and v.size in known]
            choices=[]
            for mask in range(1<<len(eligible)):
                ids=tuple(i for j,i in enumerate(eligible) if (mask>>j)&1)
                ex=pins.disclosures(s,kind,queries,views,rows,ids)
                choices.append((len(caps.encode(ex)),ids,ex))
            ordered=sorted(choices,key=lambda p:(p[0],p[1]));positive=[v for v in ordered if v[1]]
            selected=[('all_cut_rows',choices[-1]),('least_literal_nonzero',positive[0]),('paired_parent_without_rows',choices[0]),
                      ('old_directory_plus_raw_consistency',choices[0])]
            metrics={}
            for label,(cost,ids,extra) in selected:
                fused=label!='old_directory_plus_raw_consistency'
                wire=transported([b'BNpins01' if fused else b'BCpins01',bridge if fused else source,signature,
                                  prior if fused else b'',body,opening,extra])
                read=lambda w:pins.read(s.trust,images,s.host,s.notes,kind,queries,w)
                metrics[label]=dict(**checked(wire,read,expected),cut_rows=len(ids),selector_and_raw_link_bytes=cost,
                                    raw_consistency_bytes=len(caps.encode(extra[2])),cut_membership_hashes=len(extra[1])//32)
                (where/'complete-service'/(kind+'-'+group+'-'+label+'.wire')).write_bytes(wire)
                if label=='all_cut_rows':
                    bad=deepcopy(queries);bad[-1][7]=bytes(32);refuse(lambda:pins.read(s.trust,images,s.host,s.notes,kind,bad,wire))
                    fields=unpack(wire);fields[-1][0][0][3]=bytes(32)
                    refuse(lambda:pins.read(s.trust,images,s.host,s.notes,kind,queries,transported(fields)))
            result[group][kind]=dict(queries=len(queries),all_schedules=len(choices),bytes=metrics)
    return dict(case=case,native_body_and_answers_shared=True,cohorts=result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=CASES)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--base',type=Path,default=Path('tmp/batch-source-cut-2026-11-22'))
    p.add_argument('--read',type=Path);p.add_argument('--questions',type=Path);p.add_argument('--kind',choices=('ordinary','grouped'))
    a=p.parse_args()
    if a.read:
        trust,_,host,notes=pinned(a.case,a.root);qs=caps.decode(a.questions.read_bytes())
        out=pins.read(trust,images_for(a.base,a.root),host,notes,a.kind,qs,a.read.read_bytes())
        result=dict(queries=len(out),occurrences=sum(map(len,out)),answer_sha256=sha256(caps.encode(out)).hexdigest())
    else:result=run(a.case,a.base,a.root)
    print(json.dumps(result,sort_keys=True))
