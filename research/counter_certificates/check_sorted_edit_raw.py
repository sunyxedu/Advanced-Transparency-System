"""Check signed raw-log queries from an original mapper and an independently produced sorted edit receipt."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_mapper_ranges_extended import inventory,patterns
from check_sorted_edit_source import execute,load,reject
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed
from snapshot_hash_archive import Archive
import sorted_edit_raw_service as service


def prepare(a):
    s=load(a.case,a.end)
    home=a.root/a.case/str(a.end)
    cert=home/a.parent/'receipt'
    step=(a.root/'approved/sorted_edit_source.id').read_text().strip()
    base=Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip()
    rawdir=a.root/'raw-approved'
    adapter=(rawdir/'sorted_edit_raw.id').read_text().strip()
    old=verified_journal(s.host,step,cert)
    _,_,_,_,_,original,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
    native=verified_journal(s.host,s.trust.raw_image.hex(),original)
    archive=Archive()
    m=flat.Material(s,archive)
    end=m.cuts[-1]
    expected=b'EBraw001'+bytes.fromhex(base+step)+s.trust.raw_image+m.policy+end.wire()+m.catalogue.root()
    data=service.job(bytes.fromhex(step),old,s.trust.raw_image,native)
    d=home/a.job
    d.mkdir(parents=True,exist_ok=True)
    if (d/'receipt').exists() and (d/'input').read_bytes()!=data:
        raise ValueError('existing certified raw input differs')
    (d/'input').write_bytes(data)
    (d/'expected').write_bytes(expected)
    j=dict(host=str(s.host),binary=str(rawdir/'sorted_edit_raw.bin'),base_image=base,step_image=step,
           image=adapter,assumptions=[str(cert),str(original)],bytes=len(data))
    (d/'job.json').write_text(json.dumps(j,sort_keys=True,indent=2)+'\n')
    return j


def query(a):
    s=load(a.case,a.end)
    archive=Archive()
    m=flat.Material(s,archive)
    home=a.root/a.case/str(a.end)/a.job
    j=json.loads((home/'job.json').read_bytes())
    base,step=[bytes.fromhex(j[k]) for k in ('base_image','step_image')]
    receipt=(home/'receipt').read_bytes()
    claim=verified_journal(s.host,j['image'],home/'receipt')
    signature=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
    ctx=caps.encode([receipt,signature])
    end,root=service.state(s.trust,base,step,claim,signature,s.notes)
    assert end==m.cuts[-1] and root==m.catalogue.root()
    counts={}
    for label,q in patterns(s).items():
        value=service.build(s,m,archive,q)
        packet,_=codec.encode(value)
        actual=service.cold(s.trust,base,step,j['image'],s.host,s.notes,q,ctx,codec.decode(packet))
        gold=replay.answers(s.raw,s.labels,q)
        assert actual==gold
        if label=='mixed':
            pos=next(i for i,row in enumerate(q) if row[0])
            wrong=[list(x) for x in q]
            wrong[pos][1]=bytes(32)
            reject(lambda:service.read(end,root,wrong,codec.decode(packet)))
        counts[label]=dict(questions=len(q),returned=sum(map(len,gold)),proof_bytes=len(packet),
                           cold_context_and_proof=len(ctx)+len(packet),proof_sha256=sha256(packet).hexdigest())
    reject(lambda:service.state(s.trust,bytes(32),step,claim,signature,s.notes))
    reject(lambda:service.state(s.trust,base,bytes(32),claim,signature,s.notes))
    report=dict(source_size=a.end,signed_size=s.sources['ordinary'][2],receipt_sha256=sha256(receipt).hexdigest(),
                historical_roots=[v.size for v in m.cuts],workloads=counts)
    (home/'queries.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','query'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--parent')
    p.add_argument('--threads',type=int,default=6)
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'query':query,'execute':execute,'prove':execute}[a.action](a),sort_keys=True))
