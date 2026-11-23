"""Verify an entire original CARRY and genuine small-log authority before answering old-window queries under new native shapes."""

import argparse
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path

from check_extended_source_queries import questions
from check_four_slot_workloads import OUT
from check_named_prefix_patricia import calendar,inputs,trace
from check_shared_window_service import wanted
import external_prefix_caps as caps
from four_slot_archive import verify
from four_slot_publisher import Canonical
from multihead_repair_receiver import best_transport,transport
from named_prefix_patricia import Archive,Layout,LEXICAL
import named_patricia_source as src
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_manifest_source as carry


def transform(base,kind):
    index=Canonical(base,kind);index.store.roots=[index.emit(v) for v in base.roots]
    return index.store


def served(trust,host,notes,axis,mode,requests,wire,*,materialize=transform,verify_point=verify):
    source,packets=transport(wire);base,views=src.authorize(Layout(axis),trust,host,notes,source)
    require(len(packets)==len(requests),'different native historical request count')
    archive=materialize(base,mode);result=[]
    for req,packet in zip(requests,packets,strict=True):
        epoch,pin,raw,key,lo,hi,last,held=req
        require(type(epoch) is int and 0<=epoch<len(views) and held==views[epoch].mapping,'unverified held original BI root')
        result.append(src.read(archive.layout,archive.root(epoch),views[epoch],(key,pin,raw,lo,hi,last),packet,verify_point=verify_point))
    return views,[archive.root(e) for e in range(len(views))],result


def run(case,n):
    rows,labels,leaves,sample,trust,_=inputs(case,n);dates=calendar(case,n,0)
    manifests,edits,expected,parts,facts=trace(labels,leaves,sample,trust,dates);genuine=build_case(case,n)
    require(list(expected)==genuine.views['ordinary'],'independent chronological roots disagree')
    req=questions(genuine,'ordinary',False);gold=wanted(genuine,req)
    certificate=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(dates))/'source.receipt'
    receipt=certificate.read_bytes();out={};area=OUT/(case+str(n)+'-certified');area.mkdir(parents=True,exist_ok=True)
    for axis in (0,LEXICAL):
        layout=Layout(axis);base=Archive(layout)
        for group in edits:base.append(group)
        disclosure=caps.encode([b'NPsrc001',receipt,genuine.signature,carry.encode(manifests),facts if axis else []])
        for mode in ('binary','radix4','paired'):
            archive=transform(base,mode);packets=[]
            for e,pin,raw,key,lo,hi,last,held in req:
                prior=parts.get(key,());i=bisect_right(prior,e,key=lambda row:row[0]);head=prior[i-1][1] if i else None
                packets.append(src.response(archive,e,(key,pin,raw,lo,hi,last),head,sample.tree.at(expected[e].size),rows))
            warm,codec=best_transport(packets);wire,coldcodec=best_transport([disclosure,packets])
            label=('lex' if axis else 'hash')+'-'+mode;path=area/(label+'.cold');path.write_bytes(wire)
            old,roots,answers=served(trust,genuine.host,genuine.notes,axis,mode,req,path.read_bytes())
            require(list(old)==expected and answers==gold and roots==[archive.root(e) for e in range(len(old))],
                    'independent source authority, historical query or derived root mismatch')
            bad=[list(v) for v in req];bad[-1][-1]=bytes(32)
            if label=='hash-radix4':
                try:served(trust,genuine.host,genuine.notes,axis,mode,bad,wire)
                except ValueError:pass
                else:raise AssertionError('accepted unheld root')
            out[label]=dict(warm=len(warm),warm_codec=codec,cold=len(wire),cold_codec=coldcodec,queries=len(req),
                original_certificate_bytes=len(receipt),source_release_count=len(dates),original_certificate=sha256(receipt).hexdigest(),
                answers=sha256(caps.encode(answers)).hexdigest(),old_bi=sha256(b''.join(s.mapping for s in old)).hexdigest(),
                physical=sha256(b''.join(roots)).hexdigest(),source_packet_bytes=len(disclosure))
            print(case,n,label,len(req),len(warm),len(wire),flush=True)
    (area/'verified.json').write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
