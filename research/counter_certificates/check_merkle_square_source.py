"""Certify Merkle² roots from public raw receipts and answer historical queries across original block interiors."""

import argparse
from base64 import b64decode, b64encode
from bisect import bisect_right
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from struct import pack, unpack
import subprocess
import sys

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_merkle_square_public import build
from checkpoint_buffer import compact_ref
import checkpoint_manifest as cm
import fork_checkpoint as fork
from compact_history_read import exact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import nested_postings as history
import source_refinement as refine
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


def native(binary,batches,queries,trusted=None,*,export=False,packets=None):
    data=dict(Start=0,Batches=batches,Probes=queries,Rounds=1,Trusted=trusted)
    if export:
        data["ExportRanges"]=True
    if packets is not None:
        data["Packets"]=packets
    result=subprocess.run([binary],input=json.dumps(data).encode(),capture_output=True,env=dict(os.environ,GOMAXPROCS="1"))
    if result.returncode:
        raise RuntimeError(result.stderr.decode()[-1800:])
    return json.loads(result.stdout)


def reference_input(a):
    data=a.corpus.read_bytes()
    verify=[sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(verify,input=data,check=True,capture_output=True)
    raw=[b64decode(s,validate=True) for s in json.loads(data)["Texts"]]
    ids=json.loads((a.images/"images.json").read_bytes())
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert ids["policy"]==mapper.hex()
    tree=Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    blocks=[]
    receipts=[]
    common_seconds=0
    end=0
    chain=fork.EMPTY_CHAIN
    if a.cuts is not None:
        assert not a.blocks and a.fork_sources and all(x<y for x,y in zip([0]+a.cuts,a.cuts))
        stops=a.cuts
    else:
        stops=[]
        for folder in a.blocks:
            meta=json.loads((folder/"source.json").read_bytes())
            assert meta["base"]==(stops[-1] if stops else 0)
            stops.append(meta["base"]+meta["count"])
    assert stops and stops[-1]<=len(raw)
    with policy(a.reader,a.wasm,mapper) as project:
        labels=[]
        for i in range(0,stops[-1],256):
            labels.extend(project(raw[i:min(i+256,stops[-1])]))
    for index,stop in enumerate(stops,1):
        start,end=end,stop
        m,_=cm.make(mapper,start,raw[start:end],labels[start:end])
        public=m.statement()
        if a.blocks:
            folder=a.blocks[index-1]
            meta=json.loads((folder/"source.json").read_bytes())
            assert (folder/"source.expected").read_bytes()==public and tree.at(end).root.hex()==meta["root_at_end"]
        blocks.append((start,end,public))
        if a.fork_sources:
            chain=fork.append(chain,public)
            part=a.fork_sources/str(index)
            source=part/"source.receipt"
            assert verified_journal(a.host,ids["source"],source)==fork.source_journal(mapper,end,index,chain)
            common_seconds+=json.loads((part/"step.json").read_bytes())["prove_seconds"]
            receipts=[source]
        else:
            source=folder/"source.receipt"
            assert meta["source_image"]==ids["source"] and verified_journal(a.host,ids["source"],source)==public
            receipts.append(source)
            common_seconds+=meta["seconds"]
    return data,raw,tree,ids,mapper,blocks,receipts,common_seconds,labels


def check(a):
    data,raw,tree,ids,mapper,blocks,receipts,common_seconds,labels=reference_input(a)
    a.output.mkdir(parents=True,exist_ok=True)
    entries,batches,boundaries=[],[],[]
    ends=[]
    boundary_tree=Directory(TreeHash,True)
    payload=bytearray(pack(">I",len(blocks)))
    for start,stop,public in blocks:
        m,rows=cm.make(mapper,start,raw[start:stop],labels[start:stop])
        assert m.statement()==public
        payload.extend(public+b"".join(m.roots)+m.entries())
        stride=a.stride if a.stride is not None else stop-start
        assert 0<stride<1<<32
        if a.stride is not None:
            packets,opens=refine.open_packets(start,stop-start,stride,rows)
            payload.extend(pack(">I",stride))
            for l,r in opens:
                payload.extend(compact_ref(l)+compact_ref(r))
        else:
            packets=[rows]
        at=start
        for packet in packets:
            until=min(stop,at+stride)
            before=len(entries)
            batch=[]
            for key,n in packet:
                batch.append(dict(Key=b64encode(key.to_bytes(32,"big")).decode(),Value=b64encode(compact_ref(n.ref)).decode()))
                entries.append((key,n))
            boundaries.append(pack(">QQII",at,until,before,len(entries)))
            boundary_tree.append_leaf(TreeHash.leaf(boundaries[-1]))
            batches.append(dict(End=until,Entries=batch))
            ends.append(until)
            at=until
        assert at==stop
    end=ends[-1]
    keys=sorted({k for row in labels for k in set(row)}|{b"entire-reference.absent."})
    cases,requests=[],{}
    ordinals={}
    for pin in range(end+1):
        verify_consistency(pin,end,tree.at(pin).root,tree.at(end).root,consistency_path(tree.at(end),pin))
        for key in keys:
            for lo,hi in sorted({(0,pin),(pin//3,2*pin//3),(pin//2,pin),(pin,pin)}):
                hits=tuple(i for i in range(lo,hi) if key in labels[i])
                for latest in (False,True):
                    claim=hits[-1] if latest and hits else None
                    left=lo if claim is None else claim
                    request=None
                    if left<hi:
                        a1,b1=bisect_right(ends,left),bisect_right(ends,hi-1)
                        for boundary in {a1,b1}:
                            verify_inclusion(len(ends),boundary,TreeHash.leaf(boundaries[boundary]),boundary_tree.root(),
                                             inclusion_path(boundary_tree.at(len(ends)),boundary))
                        raw_lo,raw_lo_end,norm_lo,_=unpack(">QQII",boundaries[a1])
                        raw_hi_start,raw_hi,_,norm_hi=unpack(">QQII",boundaries[b1])
                        assert raw_lo<=left<raw_lo_end and raw_hi_start<=hi-1<raw_hi
                        request=(raw_lo,raw_hi,route(key))
                        assert ordinals.setdefault(request,(norm_lo,norm_hi))==(norm_lo,norm_hi)
                        if request not in requests:
                            requests[request]=len(requests)
                    cases.append((request,left,hi,latest,claim,hits[-1:] if latest else hits))
    queries=[dict(Low=l,High=h,NormLow=ordinals[l,h,k][0],NormHigh=ordinals[l,h,k][1],
                  Key=b64encode(k.to_bytes(32,"big")).decode(),Kind="complete") for l,h,k in requests]
    results={}
    for alg in a.algorithms:
        kind=1 if alg=="shake" else 2
        binary,harness,version=build(a,sha256_reference=(kind==2))
        official=native(binary,batches,[])
        digest=official["Digest"]
        assert digest["Size"]==len(entries)
        roots=[b64decode(h,validate=True) for h in digest["Roots"] or ()]
        assert len(roots)==len(entries).bit_count() and all(len(v)==32 for v in roots)
        version=1+int(bool(a.fork_sources))+2*int(a.stride is not None)
        expected=(f"MSQROOT{version}".encode()+mapper+bytes([kind])+pack(">Q",end)+tree.at(end).root+pack(">I",len(ends))+
                  boundary_tree.root()+pack(">I",len(entries))+b"".join(roots))
        path=a.output/f"{alg}.input"
        path.write_bytes(f"MSQIN00{version}".encode()+bytes([kind])+payload)
        journal=a.output/f"{alg}.journal"
        exe=subprocess.run([a.host,"execute",a.images/"checkpoint_reference.bin",path,journal,*receipts],
                           capture_output=True,text=True)
        if exe.returncode:
            raise RuntimeError(exe.stderr[-2200:])
        assert journal.read_bytes()==expected,"guest and author-derived roots differ"
        damaged=a.output/f"{alg}.invalid.input"
        for invalid in (path.read_bytes()+b"\0",b"MSQIN000"+path.read_bytes()[8:]):
            damaged.write_bytes(invalid)
            rejected=subprocess.run([a.host,"execute",a.images/"checkpoint_reference.bin",damaged,
                                     a.output/f"{alg}.invalid.journal",*receipts],capture_output=True)
            assert rejected.returncode!=0,"reference accepted malformed source framing"
        stats={}
        if a.prove:
            receipt=a.output/f"{alg}.receipt"
            stats=prove(a.host,a.images/"checkpoint_reference.bin",ids["reference"],path,receipt,expected,receipts)
            assert verified_journal(a.host,ids["reference"],receipt)==expected
        report=native(binary,batches,queries,digest,export=True)
        assert report["Digest"]==digest and len(report["Queries"])==len(requests)
        packets=[q["Packet"] for q in report["Queries"]]
        assert native(binary,[],queries,digest,packets=packets)==len(queries)
        positive=0
        for request,lo,hi,latest,claim,expected_rows in cases:
            nodes,authenticated=[],[]
            if request is not None:
                packet=packets[requests[request]]
                for item in packet.get("Hits",()):
                    k,n=entries[item["Pos"]]
                    descriptor=exact_ref(b64decode(item["Value"],validate=True))
                    assert k==request[2] and n.ref==descriptor
                    nodes.append(n)
                    authenticated.append(descriptor)
            proof=history.prove(nodes,lo,hi,False)
            got=history.read(tuple(authenticated),lo,hi,False,proof)
            if latest:
                assert not got if claim is None else len(got)==1 and got[0][0]==claim
            assert got==tuple((i,TreeHash.leaf(raw[i])) for i in expected_rows)
            positive+=bool(got)
        results[alg]=dict(execution=exe.stdout.strip(),program_witness_bytes=path.stat().st_size,
                          original_queries=len(cases),positive=positive,native_query_proofs=len(requests),
                          detached_normalized_json_median=median(len(json.dumps(v,separators=(",",":")).encode()) for v in packets)
                          if packets else 0,
                          verified_receipt=a.prove,digest=digest,harness=harness,go=version,**stats)
        result=dict(corpus=sha256(data).hexdigest(),end=end,source_blocks=[b for _,b,_ in blocks],directory_blocks=ends,stride=a.stride,normalized=len(entries),
                    source_seconds_common=common_seconds,boundary_root=boundary_tree.root().hex(),images=ids,results=results)
        (a.output/"reference.json").write_text(json.dumps(result,indent=2)+"\n")
        print(alg,results[alg]["execution"],stats.get("seconds"),len(cases),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","images","upstream","go","output"):
        p.add_argument(field,type=Path)
    p.add_argument("blocks",nargs="*",type=Path)
    p.add_argument("--cuts",type=int,nargs="+")
    p.add_argument("--stride",type=int)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--algorithms",nargs="+",choices=("shake","sha256"),default=("shake","sha256"))
    p.add_argument("--prove",action="store_true")
    p.add_argument("--fork-sources",type=Path)
    check(p.parse_args())
