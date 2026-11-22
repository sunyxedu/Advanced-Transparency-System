"""Exercise exact point and range guarantees under both genuine original native issuers."""

import argparse
import json
from pathlib import Path

from check_extended_source_queries import questions
from check_sorted_edit_source import execute,load,reject
import check_shared_window_service as original
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from packed_digit_runs import require
import pascal_source_native as legacy
from range_endpoint_weights import all_keyed,constrained_optimum,layout as materialize,tune
from point_range_capacity import best_budgets
import range_shape_custody as proof
import shared_window_codec as codec
from snapshot_hash_archive import Archive


def material(a):
    s=load(a.case,a.end)
    prior=Path('tmp/flat-sorted-source-2026-11-22')
    image=(prior/'approved/flat_sorted_source.id').read_text().strip()
    receipt=prior/(a.case+str(a.end))/'receipt'
    bh=verified_journal(s.host,image,receipt)
    archive=Archive()
    flat.Material(s,archive)
    root,tape,leaves=legacy.old_shape(archive)
    assert root==(flat.Anchor.parse(bh).last.count,flat.Anchor.parse(bh).last.digest)
    keys=sorted(archive.terms)
    rows=[(k,p,archive.raw_hashes[p]) for k,p in keys]
    marginals=all_keyed(keys)
    if a.optimal_weight:
        h,t=best_budgets(len(rows))[0]
        shape,price,states=constrained_optimum(*marginals,h,t,state_limit=1_000_000)
        layout=materialize(rows,shape)
        stats=dict(point=h,range_limit=t,weighted_optimum=price,verified_dp_states=states)
    else:
        layout,stats=tune(rows,*marginals)
    return s,image,receipt,bh,tape,leaves,layout,stats


def prepare(a):
    s,old,receipt,bh,tape,leaves,layout,stats=material(a)
    build=a.root/'shape-approved'
    image=(build/'range_shape_source.id').read_text().strip()
    body,claim=proof.make(bytes.fromhex(old),bh,tape,leaves,layout)
    d=a.root/a.case/str(a.end)/a.job
    d.mkdir(parents=True,exist_ok=True)
    require(not (d/'receipt').exists() or (d/'input').read_bytes()==body,'changed approved experiment')
    (d/'input').write_bytes(body);(d/'expected').write_bytes(claim)
    job=dict(host=str(s.host),image=image,binary=str(build/'range_shape_source.bin'),
             assumptions=[str(receipt)],bytes=len(body),source_size=a.end,occurrences=layout.count,fees=proof.fees(layout),tuning=stats)
    (d/'job.json').write_text(json.dumps(job,indent=2)+'\n')
    return job


def verify(a):
    s,old,_,bh,_,_,layout,stats=material(a)
    d=a.root/a.case/str(a.end)/a.job
    job=json.loads((d/'job.json').read_bytes())
    result={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        context=[b'QSctx001',(d/'receipt').read_bytes(),bh,prior,caps.encode(s.signature)]
        state,metrics=proof.approve(kind,s.trust,job['image'],old,s.images[kind],s.host,s.notes,context)
        assert metrics==proof.fees(layout) and metrics[0]==stats['point'] and metrics[3]==stats['range_limit']
        reject(lambda:proof.approve(kind,s.trust,job['image'],'00'*32,s.images[kind],s.host,s.notes,context))
        for label,q in [('sparse',questions(s,kind,False)),('all',s.requests[kind])]:
            body=legacy.build_query(s,layout,kind,q)
            packet,_=codec.encode(body)
            actual=legacy.read_query(state,q,codec.decode(packet))
            assert list(actual)==list(original.wanted(s,q))
            result[kind+'-'+label]=dict(queries=len(q),returned=sum(map(len,actual)),compact_query_bytes=len(packet))
    (d/'source-checks.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','prove','verify','execute'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    p.add_argument('--threads',type=int,default=6)
    p.add_argument('--optimal-weight',action='store_true')
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'prove':execute,'execute':execute,'verify':verify}[a.action](a),sort_keys=True))
