"""Directly derive retrospective cuts from sparse genuine BI/BG2 endpoints that already authenticate both raw and CARRY."""

import argparse
from bisect import bisect_left
from dataclasses import replace
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from check_derived_source_cut import pack as transport,unpack
from check_source_cut_batch import CASES,_signed,refuse
from ct_semantic_index import verified_journal
from monotone_graph import Reader
from original_extension_indexes import build_case
from packed_digit_runs import require
import registered_rows as grouped
from rfc_source_batch import aligned_widths
import shared_issuance_cover as issued
import shared_window_genesis_head as signed
from shared_window_service import release
import source_cut_batch as batch
from vindex_history import uint


def native(kind,trust,image,journal,signature,notes):
    p=trust.rules();r=Reader(journal);bi=kind=='ordinary'
    require(trust.parts[2]==2 and r.take(8)==(b'BIclaim1' if bi else b'BGclaim2') and r.take(2)==bytes((2,p.bits))
            and r.take(32)==p.scope and r.take(32)==trust.raw_image,'different original cumulative-source interface')
    state=binary.Endpoint if bi else grouped.State
    older,tip=state.parse(r),state.parse(r);r.done()
    require(older==(binary.genesis(p) if bi else grouped.genesis(p)) and 0<tip.index<p.stride,'different original directory genesis')
    end=tip.state if bi else tip.cut
    n,h=_signed(trust,end.size,end.raw,signature,notes)
    return (p,tip,n,h) if bi else grouped.VerifiedGroupSource(p,tip,n,h)


def direct(kind,trust,image,host,notes,cuts,packet,*,decode_receipt=bytes):
    tag,blob,signature,immediate,groups,views=unpack(packet)
    require(tag==b'BUtail01' and kind in ('ordinary','grouped') and type(blob) is bytes,'different authorized source')
    with TemporaryDirectory() as temp:
        path=Path(temp)/'native';path.write_bytes(decode_receipt(blob))
        journal=verified_journal(host,image,path)
    licensed=native(kind,trust,image,journal,signature,notes)
    ids=sorted({*immediate,*(g[0] for g in groups)})
    heads,clocks=issued.verify_with_clocks(licensed,ids,views)
    answers={}
    def cut(i):
        n,raw,_=release(kind,heads[i]);return batch.Cut(n,i,clocks[i],raw)
    for i in immediate:
        v=cut(i);require(v.size in cuts and v.size not in answers,'irrelevant or duplicate original head');answers[v.size]=v
    pending=[v for v in cuts if v not in answers];a=0
    for epoch,count,proof in groups:
        require(uint(count) and 0<count<=len(pending)-a,'incomplete cutoff group')
        for v in batch.suffix(trust.policy,cut(epoch),pending[a:a+count],proof):
            answers[v.size]=v
        a+=count
    require(a==len(pending) and len(answers)==len(cuts),'incomplete original cutoff selection')
    return [answers[t] for t in cuts]


def run(case,base,root):
    end,cuts=CASES[case];s=build_case(case,end,root=root)
    calendar=[v.size for v in s.views['ordinary']]
    immediate=[calendar.index(t) for t in cuts if t in calendar]
    by_frame={}
    for t in cuts:
        if t not in calendar:by_frame.setdefault(bisect_left(calendar,t),[]).append(t)
    epochs=list(by_frame);terminal=len(calendar)-1
    target=batch.verify(s.trust.raw_image,verified_journal(s.host,s.trust.raw_image.hex(),base/case/'parent'),
                        (base/case/'input').read_bytes())[1]
    result={}
    for kind in ('ordinary','grouped'):
        receipt=s.receipts[kind].read_bytes();signatures=(s.signature,signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes,digest_only=True))
        best=None;options=0
        for mask in range(1<<max(0,len(epochs)-1)):
            blocks=[]
            for i,e in enumerate(epochs):
                if i==0 or (mask>>(i-1))&1:blocks.append([])
                blocks[-1].append(e)
            for final_tip in ((False,True) if epochs and epochs[-1]<terminal else (False,)):
                seals=[];ranges=[]
                for j,block in enumerate(blocks):
                    ec=terminal if j==len(blocks)-1 and final_tip else block[-1]
                    begin=block[0]-1;n=calendar[begin];requested=tuple(t for e in block for t in by_frame[e])
                    wire=bytearray(pack('>IQ',begin,n))
                    if begin:
                        wire.extend(s.ordinary.states[begin].vm)
                        tree=s.tree.at(n);p=0
                        for w in aligned_widths(0,n):wire.extend(tree.subroot(p,w));p+=w
                    wire.extend(batch.frames_evidence(s,requested,begin,ec))
                    seals.append([ec,len(requested),bytes(wire)]);ranges.append((begin,ec))
                    if begin:
                        trusted=s.ordinary.states[ec];last=batch.Cut(trusted.state.size,ec,trusted.vm,trusted.state.raw)
                        for off in (12,44):
                            broken=wire[:off]+bytes([wire[off]^1])+wire[off+1:]
                            refuse(lambda:batch.suffix(s.trust.policy,last,requested,broken))
                        refuse(lambda:batch.suffix(s.trust.policy,replace(last,raw=bytes(32)),requested,bytes(wire)))
                ids=sorted({*immediate,*(b[0] for b in seals)})
                views=s.catalogues[kind].prove(ids)
                for signature in signatures:
                    candidate=transport([b'BUtail01',receipt,signature,immediate,seals,views]);options+=1
                    if best is None or len(candidate)<len(best[0]):best=(candidate,ranges,sum(len(v[2]) for v in seals),len(views))
        packet,ranges,payload,heads=best
        assert direct(kind,s.trust,s.images[kind],s.host,s.notes,cuts,packet)==target
        (base/case/(kind+'-direct-suffix')).write_bytes(packet)
        result[kind]=dict(bytes=len(packet),frame_ranges=ranges,frames_visited=sum(b-a for a,b in ranges),
                          suffix_payload_bytes=payload,historical_views_bytes=heads,already_issued=immediate,plans_and_transports=options)
    return dict(case=case,cutoffs=cuts,requires_independently_verified_original_raw_and_chain=True,original_issuers=result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=CASES)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--base',type=Path,default=Path('tmp/batch-source-cut-2026-11-22'))
    a=p.parse_args();print(json.dumps(run(a.case,a.base,a.root),sort_keys=True))
