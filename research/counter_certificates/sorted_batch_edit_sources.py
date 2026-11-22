"""Check common-fragment edits against every old/new pair of the two real original flat source views."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_alphabetic_menu_large import sha_meter
from check_shared_window_service import open128
from ct_semantic_index import verified_journal
import flat_sorted_source as authority
from monotone_graph import Reader
from original_extension_indexes import build_case
from snapshot_hash_archive import Archive
from sorted_batch_edit import TAG,generate,verify


def prices(wire,b):
    """Structural evidence and charges for the directly transmitted format, excluding the shared source batch."""
    if not b:
        assert not wire
        return dict(old_terms=0,guards=0,opaque=0,program_bytes=0,expected_sha_blocks=0)
    reader=Reader(wire)
    assert reader.take(8)==TAG
    m=reader.number(4)
    guards=0
    for _ in range(m):
        tag=reader.number(1)
        if tag==0:
            reader.take(40)
        else:
            assert tag==1
            reader.take(72)
            guards+=1
    opbytes=(max(0,2*m-1)+7)//8+(2*(2*(m+b)-1)+7)//8
    assert len(wire)-reader.at==opbytes
    # One native ASbranch or BHentry1 costs two SHA compression blocks.
    return dict(old_terms=m,guards=guards,opaque=m-guards,program_bytes=opbytes,
                expected_sha_blocks=2*(guards+b+max(0,m-1)+m+b-1))


def original(case,end,folder):
    s=open128(case) if end==128 else build_case(case,end)
    archive=Archive(stride=1)
    material=authority.Material(s,archive)
    source=Path('tmp/flat-sorted-source-2026-11-22')
    image=(source/'approved/flat_sorted_source.id').read_text().strip()
    receipt=source/(case if end==128 else case+str(end))/'receipt'
    checked={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        ctx=authority.cold(kind,s.trust,image,receipt,s.images[kind],prior,s.signature,s.host,s.notes)
        for i,h in enumerate(archive.heads):
            issued=s.ordinary.issuance(i) if kind=='ordinary' else s.grouped.issued(i)
            cut=authority.read_native_cut(ctx,*material.opening(i),issued)
            assert (cut.count,cut.digest)==(h.count,h.digest)
            if i in checked:
                assert checked[i]==cut
            checked[i]=cut
    output=folder/(case+str(end))
    output.mkdir(exist_ok=True,parents=True)
    pairs=[]
    for i in range(len(material.frames)):
        rows=[]
        for j in range(i+1,len(material.cuts)):
            rows.extend(material.records[j-1])
            old,new=archive.snapshot(i),archive.snapshot(j)
            compact=generate(old,new,rows)
            full=generate(archive.snapshot(i),archive.snapshot(j),rows,disclose_all=True)
            with sha_meter() as meter:
                result=verify(checked[i],checked[j].size,rows,compact)
            assert result==(checked[j].count,checked[j].digest)==verify(checked[i],checked[j].size,rows,full)
            stat=prices(compact,len(rows))
            assert meter['blocks']==stat['expected_sha_blocks'] and len(compact)<=len(full)
            filename=output/f'{i}-{j}.proof'
            filename.write_bytes(compact)
            pairs.append(dict(old=i,new=j,old_count=checked[i].count,new_count=checked[j].count,
                              inserted=len(rows),proof_bytes=len(compact),full_BEedit01_bytes=len(full),
                              old_pages_read=len(old.reads),new_pages_read=len(new.reads),
                              historical_reconstruction_hashes=old.hashes+new.hashes,
                              **stat,actual_verifier_sha=dict(meter)))
    consecutive=[x for x in pairs if x['new']==x['old']+1]
    metrics=dict(case=case,raw_records=end,genuine_issuer_kinds=2,native_cuts=len(checked)-1,all_verified_pairs=len(pairs),
                 old_flat_receipt_sha256=sha256(receipt.read_bytes()).hexdigest(),
                 cumulative_consecutive_bytes=sum(v['proof_bytes'] for v in consecutive),
                 full_consecutive_bytes=sum(v['full_BEedit01_bytes'] for v in consecutive),
                 cumulative_consecutive_verifier_blocks=sum(v['actual_verifier_sha']['blocks'] for v in consecutive),
                 pairs=pairs)
    (output/'checked.json').write_text(json.dumps(metrics,sort_keys=True)+'\n')
    return metrics


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('end',type=int)
    parser.add_argument('--output',type=Path,default=Path('tmp/sorted-batch-edit-2026-11-22'))
    args=parser.parse_args()
    print(json.dumps(original(args.case,args.end,args.output),sort_keys=True))
