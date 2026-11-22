"""Price one compressed proof for historical source windows at early and late covering sorted roots."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
import check_shared_window_service as small
from check_snapshot_hash_archive import source_frames
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import compact_snapshot_hash as compact
import external_prefix_caps as caps
import flat_sorted_source as flat
import rank_envelope_batch as ranks
import shared_window_codec as codec
from snapshot_hash_archive import Archive,read
import snapshot_window_service as windows


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("accepted altered original source evidence")


def real(s,case,receipts,out,label=None):
    out.mkdir(parents=True,exist_ok=True)
    members=Archive(1)
    material=flat.Material(s,members)
    image=(receipts/'approved/flat_sorted_source.id').read_text().strip()
    label=case if label is None else label
    file=receipts/label/'receipt'
    proof=file.read_bytes()
    statement=verified_journal(s.host,image,file)
    golden=small.load(s.graph,'answers')
    sets=small.workloads(s,case)
    # All requests refer to the real last issuance, but only search the earliest release.
    last=material.cuts[-1]
    first=material.cuts[1]
    keys=sorted({q[3] for q in s.requests['ordinary']})
    sets['late-pin-early-window']=(None,[[last.epoch,last.size,last.raw,k,0,first.size,last_only,None]
                                         for k in keys for last_only in (False,True)])
    if label!=case:
        hit=next(k for row in reversed(s.labels[:last.size]) for k in row)
        missing=b"not-in-this-verified-source.example"
        require_missing=all(missing not in v for v in s.labels[:last.size])
        assert require_missing
        sets['new-latest']=(None,[[last.epoch,last.size,last.raw,hit,128,last.size,True,None]])
        sets['new-absence']=(None,[[last.epoch,last.size,last.raw,missing,0,last.size,False,None]])
    metrics={}
    for name,(ids,extra) in sets.items():
        ordinary=([s.requests['ordinary'][i] for i in ids] if ids is not None else
                  [[*q[:-1],s.views['ordinary'][q[0]].mapping] for q in extra])
        truth=tuple(small.wanted(s,ordinary))
        if ids is not None:
            assert all(sha256(caps.encode(a)).digest()==golden[i] for a,i in zip(truth,ids,strict=True))
        costs={}
        for kind in ('ordinary','grouped'):
            requests=ordinary if kind=='ordinary' else [[*q[:-1],s.views[kind][q[0]].root] for q in ordinary]
            prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
            approved=flat.bind(kind,s.trust,s.images[kind],prior,statement,s.signature,s.notes)
            context=caps.encode([proof,compact_claim(kind,s.sources[kind],requests),s.signature])
            choices={}
            for mode in ('window','raw','latest'):
                packet,work=windows.build(s,material,members,kind,requests,mode=mode)
                wire,_=codec.encode(packet)
                restored=codec.decode(wire)
                assert windows.read(approved,requests,restored)==truth
                assert windows.cold(kind,s.trust,image,s.images[kind],s.host,s.notes,requests,context,restored)==truth
                choices[mode]=dict(cover=packet[1],body=len(wire),context=len(context),cold=len(context)+len(wire),**work)
                if name=='one' and mode=='window':
                    invalid=list(restored); invalid[-1]=[*restored[-1]]
                    invalid[-1][1]=invalid[-1][1][:-1]
                    reject(lambda:windows.read(approved,requests,invalid))
                    changed=[[*q[:-1],bytes(32)] for q in requests]
                    reject(lambda:windows.read(approved,changed,restored))
            costs[kind]=choices
        metrics[name]=costs
    result=dict(records=material.cuts[-1].size,signed=approved.native[2],receipt=len(proof),workloads=metrics)
    (out/(label+'-sessions.json')).write_text(json.dumps(result,sort_keys=True)+'\n')
    return {n:min(x['cold'] for x in d['ordinary'].values()) for n,d in metrics.items()}


def big(out):
    import check_scaled_go_trace as evidence
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    source=Path('tmp/go-scaled-direct-2026-11-22')
    rows,tree,labels,_,views,_,_=evidence.build(source,save=False)
    mat=source_frames(rows,labels,CALENDAR)
    ends=[0,*CALENDAR]
    sets={k:read_questions(codec.decode((source/k/'request').read_bytes()))
          for k in ('certified-128-dense','previous-210','mixed-256','tip-single')}
    costs={}
    for stride in (1,2,3,5):
        a=Archive(stride,max(1,len(CALENDAR).bit_length()))
        for n,items in zip(CALENDAR,mat,strict=True):
            a.publish(n,items)
        per={}
        for name,q in sets.items():
            gold=caps.decode((source/name/'golden').read_bytes())
            normalized=[(route(k),l,h,f) if l<h else (route(k),0,0,f) for i,n,r,k,l,h,f,x in q]
            pins={n:r for _,n,r,*_ in q}
            assert all(tree.at(n).root==r for n,r in pins.items()) and all(views[r[0]].mapping==r[-1] for r in q)
            options={}
            for mode,cover in [('window',bisect_left(ends,max(h for _,_,h,_ in normalized))),
                               ('raw',bisect_left(ends,max(r[1] for r in q))),('latest',len(CALENDAR))]:
                snap=a.snapshot(cover)
                plain=snap.prove(normalized,rows)
                packed=compact.compact(snap.head,normalized,plain)
                # All computed application maps, their issued raw sizes and the source identity are held.
                # For previously unissued requested raw sizes, include the native original multipin evidence.
                remaining={a2:h for a2,h in pins.items() if a2 not in ends}
                remaining[len(rows)]=tree.at(len(rows)).root
                raw_link=bytearray()
                ranks._raw_packet(tree.at(len(rows)),ranks._params(len(rows),remaining),(),remaining,raw_link)
                wire,_=codec.encode([b'BHwarm01',cover,bytes(raw_link),packed])
                tag,c,links,body=codec.decode(wire)
                assert tag==b'BHwarm01' and c==cover
                from monotone_graph import Reader
                reader=Reader(links)
                ranks._read_raw(len(rows),ranks._params(len(rows),remaining),(),remaining,{},reader)
                reader.done()
                found=read(a.heads[c],normalized,body)
                assert [sha256(caps.encode(x)).digest() for x in found]==gold
                options[mode]=dict(bytes=len(wire),raw_geometry=len(raw_link),snapshot_epoch=c,prover=snap.hashes,
                                   pages=len(snap.reads),individual_output_bytes=sum(len(v) for ans in found for _,v in ans))
                if stride!=1:
                    assert options[mode]['bytes']==costs['1']['workloads'][name][mode]['bytes']
            per[name]=options
        costs[str(stride)]=dict(storage=a.storage(),workloads=per)
    (out/'large-sessions.json').write_text(json.dumps(costs,sort_keys=True)+'\n')
    return {k:{name:min(z['bytes'] for z in v.values()) for name,v in x['workloads'].items()} for k,x in costs.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('large','sabre','go'))
    p.add_argument('--receipts',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22'))
    p.add_argument('--end',type=int)
    args=p.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    if args.end is not None:
        from original_extension_indexes import build_case
        result=real(build_case(args.case,args.end),args.case,args.receipts,args.out,args.case+str(args.end))
    elif args.case=='large':
        result=big(args.out)
    else:
        result=real(small.open128(args.case),args.case,args.receipts,args.out)
    print(json.dumps(result,sort_keys=True))
