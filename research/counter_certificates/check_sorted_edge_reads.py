"""Independently check a signed relative large transition and detached fully closed native/raw queries."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

from alphabetic_source import compact_claim
from check_ct_certified_service import policy
from check_extended_source_queries import questions
from check_mapper_ranges_extended import patterns
from check_sorted_edit_edges import config,keys
from check_sorted_edit_source import reject
import check_shared_window_service as original
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
import raw_window_replay as raw_gold
import shared_window_codec as codec
import shared_window_genesis_head as signed
import snapshot_window_service as native
import sorted_edge_reader as receiver
import sorted_edit_raw_service as raw
from snapshot_hash_archive import Archive


def run(a):
    s,m,arc=config(a)
    img,base,step=keys(a)
    d=a.root/a.case/str(a.end)/a.job
    meta=json.loads((d/'job.json').read_bytes())
    receipt=(d/'receipt').read_bytes()
    claim=verified_journal(s.host,img.hex(),d/'receipt')
    report=dict(sha256=sha256(receipt).hexdigest(),receipt_bytes=len(receipt),kind=meta['kind'],
                first=meta['first'],last=meta['last'])
    if meta['kind'] in ('leaf','join'):
        from scaled_go_direct_source import original as large_source
        trust,module,reader,note,records,tree,signature=large_source()
        require_signed=signed.read(trust.origin,tree.at(len(records)),signature,note)
        labels=[]
        with policy(reader,module,trust.policy) as run_policy:
            for i in range(0,len(records),256):
                labels.extend(run_policy(records[i:i+256]))
        assert len(labels)==len(s.labels) and all(a==tuple(b) for a,b in zip(labels,s.labels,strict=True))
        assert records==s.raw
        material=flat.Material(SimpleNamespace(raw=records,labels=labels,trust=trust,views=s.views),Archive())
        t=meta['first']
        latest,catalogue=receiver.relative(claim,img,trust.policy,material.cuts[t],material.catalogue.at(t).root)
        assert latest==material.cuts[meta['last']] and catalogue==material.catalogue.at(meta['last']).root
        reject(lambda:receiver.relative(claim,img,trust.policy,material.cuts[t-1],material.catalogue.at(t).root))
        report.update(signed_head=require_signed[0],raw_records_replayed=len(records),earlier_anchor=material.cuts[t].size,
                      close_to=latest.size,terminal_bodies_locally_verified=True,full_history_succinct=False)
    elif meta['kind']=='raw':
        table=patterns(s)
        signature=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
        context=caps.encode([receipt,signature])
        work={}
        for k,requests in table.items():
            body=raw.build(s,m,arc,requests)
            packet,_=codec.encode(body)
            truth=raw_gold.answers(s.raw,s.labels,requests)
            assert receiver.cold('raw',s.trust,base,step,img,None,s.host,s.notes,requests,context,codec.decode(packet))==truth
            work[k]=dict(requests=len(requests),returned=sum(map(len,truth)),body=len(packet),total=len(context)+len(packet))
        report['workloads']=work
    else:
        old=Path('tmp/flat-sorted-source-2026-11-22')/(a.case+str(a.end))/'receipt'
        assert claim[104:]==verified_journal(s.host,base.hex(),old)
        work={}
        for kind in ('ordinary','grouped'):
            for label,requests in [('sparse',questions(s,kind,False)),('dense',questions(s,kind,True)),('all',s.requests[kind])]:
                body,_=native.build(s,m,arc,kind,requests)
                packet,_=codec.encode(body)
                prior=compact_claim(kind,s.sources[kind],requests)
                context=caps.encode([receipt,prior,s.signature])
                truth=original.wanted(s,requests)
                assert list(receiver.cold(kind,s.trust,base,step,img,s.images[kind],s.host,s.notes,requests,context,codec.decode(packet)))==list(truth)
                work[kind+'-'+label]=dict(requests=len(requests),returned=sum(map(len,truth)),body=len(packet),total=len(context)+len(packet))
        report['workloads']=work
    (d/'fresh-queries.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case')
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    print(json.dumps(run(p.parse_args()),sort_keys=True))
