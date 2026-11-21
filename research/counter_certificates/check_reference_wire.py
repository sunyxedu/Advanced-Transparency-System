"""Compare two complete original-byte proof packets from independently verified source and directory checkpoints."""

import argparse
from base64 import b64encode
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import unpack
import cbor2

from check_ct_certified_service import policy
from check_integrated_service import Reference
from check_merkle_square_public import build
from check_merkle_square_source import native
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as service
import compact_checkpoint_query as cold
from ct_balance_log import route
import fork_checkpoint as fork
import merkle_square_wire as wire
from rfc_catalog_query import verify_consistency,consistency_path
from rfc_interval_store import Records
from source_public_sample import load
from source_refinement import open_packets
import view_certificate as paired


def compare(a):
    sample=load(a.corpus.read_bytes(),a.verifier,a.ct_log)
    mapper=sha256(a.wasm.read_bytes()).digest()
    ref=Reference(build(a,sha256_reference=a.ref_mode==8)[0],2 if a.ref_mode==8 else 1)
    arc=service.Archive(9,mapper,Random(419),raw_view=(sample.tree,Records(0,sample.rows)))
    labels=[]
    chain=fork.EMPTY_CHAIN
    with policy(a.reader,a.wasm,mapper) as project:
        for start,end in zip([0]+a.cuts,a.cuts):
            rows=sample.slice(start,end)
            keys=project(rows)
            labels.extend(keys)
            m,heads=cm.make(mapper,start,rows,keys)
            chain=fork.append(chain,m.statement())
            arc.ingest(m,heads,m.statement(),stride=a.stride)
            packets=open_packets(start,end-start,a.stride,heads)[0] if a.stride else [heads]
            at=start
            for packet in packets:
                stop=min(end,at+(a.stride or end-start))
                ref.add_rows(at,stop,packet)
                at=stop
            assert at==end
    end=a.cuts[-1]
    raw_root=sample.tree.at(end).root
    public=ref.journal(mapper,end,raw_root)
    if a.reference_receipt:
        src_id=(a.source_images/"source.id").read_text().strip()
        view_id=(a.view_images/"view.id").read_text().strip()
        args=(a.host,src_id,view_id,a.source_receipt)
        r=paired.certified(*args,a.reference_receipt,mapper,a.ref_mode)
        d=paired.certified(*args,a.recursive_receipt,mapper,9)
        assert r.directory_journal==public and d.state==arc.state and r.epochs==d.epochs==len(a.cuts)
    get=wire.Verifier(ref.binary,public)
    names=sorted({k for xs in labels for k in xs})
    if a.key_limit and len(names)>a.key_limit: names=sorted(names,key=sha256_key)[:a.key_limit]
    names.append(b"never-seen-full-wire.")
    cases=[];probes=[];queries={}
    pins=sorted({0,end,*a.cuts,*(end*i//16 for i in range(17))})
    for pin in pins:
        verify_consistency(pin,sample.end,sample.tree.at(pin).root,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),pin))
        for key in names:
            for lo in sorted({0,pin//2,pin}):
                truth=tuple(i for i in range(lo,pin) if key in labels[i])
                for latest in (False,True):
                    claim=ref.last_position(key,lo,pin) if latest else None
                    left=lo if claim is None else claim
                    idx=None
                    if left<pin:
                        i,j=bisect_right(ref.ends,left),bisect_right(ref.ends,pin-1)
                        a1,_,x,_=unpack(">QQII",ref.boundaries[i])
                        _,b1,_,y=unpack(">QQII",ref.boundaries[j])
                        k=(a1,b1,key)
                        if k not in queries:
                            queries[k]=len(probes)
                            probes.append(dict(Low=a1,High=b1,Key=b64encode(route(key).to_bytes(32,"big")).decode(),
                                               NormLow=x,NormHigh=y,Kind="complete"))
                        idx=queries[k]
                    cases.append((pin,key,lo,latest,claim,idx,truth[-1:] if latest else truth))
    exported=native(ref.binary,ref.batches,probes,get.trusted,export=True)
    packets=[wire.pack_native(q["Packet"]) for q in exported["Queries"]]
    assert all(wire.unpack_native(b)==q["Packet"] for b,q in zip(packets,exported["Queries"],strict=True))
    get.authenticate(probes,packets)
    fees=[[],[]]
    negatives=[[],[]]
    positive=0
    for pin,key,lo,latest,claim,idx,truth in cases:
        original=sample.tree.at(pin).root
        norm=packets[idx] if idx is not None else None
        packet=wire.encode(ref,sample.tree,pin,key,lo,pin,latest,claim,norm,sample.rows)
        actual=get.read(pin,original,key,lo,pin,latest,packet)
        candidate=cold.encode(arc,pin,key,lo,pin,latest)
        other=cold.read(arc.p,9,arc.state,pin,original,key,lo,pin,latest,candidate)
        expected=tuple((i,sample.rows[i]) for i in truth)
        assert actual==expected and other==expected
        size=sum(len(x) for _,x in expected)
        for f,b in zip(fees,(candidate,packet),strict=True): f.append(len(b)-size)
        if key==names[-1] and lo==0 and not latest and pin:
            negatives[0].append(len(candidate));negatives[1].append(len(packet))
        if expected:positive+=1
        if not latest and key==names[-1] and lo==0 and pin==end:
            bad=cbor2.loads(packet);bad[3][2]=bytes(len(bad[3][2]))
            rejected(get.read,pin,original,key,lo,pin,latest,cbor2.dumps(bad,canonical=True))
            # A new reader has no batch verification cache or original-record store.
            direct=wire.Verifier(ref.binary,public)
            assert direct.read(pin,original,key,lo,pin,latest,packet)==()
    output=dict(original_queries=len(cases),positive=positive,unique_normalized=len(probes),size=end,
                verified_source_and_views=bool(a.reference_receipt),stride=a.stride,
                candidate_median_nonpayload_bytes=median(fees[0]),reference_median_nonpayload_bytes=median(fees[1]),
                candidate_total_nonpayload_bytes=sum(fees[0]),reference_total_nonpayload_bytes=sum(fees[1]),
                candidate_absent_median=median(negatives[0]),reference_absent_median=median(negatives[1]),
                normalization="author verifier and lossless binary-prefix packing",corpus=sha256(a.corpus.read_bytes()).hexdigest())
    if a.source_receipt:
        output["source_and_candidate_receipt_bytes"]=a.source_receipt.stat().st_size+a.recursive_receipt.stat().st_size
        output["source_and_reference_receipt_bytes"]=a.source_receipt.stat().st_size+a.reference_receipt.stat().st_size
    (a.output/"result.json").write_text(json.dumps(output,indent=2)+"\n")
    return output


def sha256_key(k):
    return sha256(b"paired-cold-query-v1"+k).digest()


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("verifier","corpus","reader","wasm","upstream","output"):
        p.add_argument(f,type=Path)
    p.add_argument("--go",type=Path,default=Path("/usr/local/go/bin/go"))
    p.add_argument("--ct-log",choices=("sabre","argon"))
    p.add_argument("--cuts",nargs="+",required=True,type=int)
    p.add_argument("--stride",type=int)
    p.add_argument("--key-limit",type=int)
    p.add_argument("--ref-mode",type=int,choices=(8,10),default=8)
    for f in ("host","source-images","view-images","source-receipt","reference-receipt","recursive-receipt"):
        p.add_argument("--"+f,type=Path)
    a=p.parse_args()
    opts=[a.host,a.source_images,a.view_images,a.source_receipt,a.reference_receipt,a.recursive_receipt]
    if any(v is None for v in opts) and any(v is not None for v in opts): p.error("all pinned receipt inputs are required together")
    a.output.mkdir(parents=True,exist_ok=True)
    print(json.dumps(compare(a),indent=2))
