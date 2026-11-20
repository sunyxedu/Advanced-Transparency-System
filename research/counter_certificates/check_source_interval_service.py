"""Resolve source, directory and interval receipts before serving any subwindow of a sparse signed original range."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
from checkpoint_overlay import verified_interval
import checkpoint_service as svc
import compact_checkpoint_query as cold
from ct_semantic_index import verified_journal
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_interval_store import Records
from source_public_sample import load


def read_interval(p,mode,span,pin,root,key,lo,hi,latest,packet):
    require(span.start<=lo<=hi<=pin<=span.end.size,"outside certified original interval")
    return cold.read(p,mode,span.end,pin,root,key,lo,hi,latest,packet)


def main(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log if a.ct else None)
    mapper=sha256(a.wasm.read_bytes()).digest()
    ids=json.loads((a.images/"images.json").read_bytes())
    assert mapper.hex()==ids["policy"] and sample.base>0
    source=[]
    verified=[]
    end=sample.base
    for folder in a.blocks:
        meta=json.loads((folder/"source.json").read_bytes())
        receipt=folder/"source.receipt"
        assert meta["source_image"]==ids["source"] and meta["base"]==end
        public=verified_journal(a.host,ids["source"],receipt)
        start,end=end,end+meta["count"]
        assert sample.tree.at(end).root.hex()==meta["root_at_end"] and (folder/"source.expected").read_bytes()==public
        source.append(receipt)
        verified.append((start,end,public))
    raw=Records(sample.base,sample.rows)
    with policy(a.reader,a.wasm,mapper) as project:
        labels=project(sample.slice(sample.base,end))
    normalized=[]
    for start,stop,public in verified:
        m,rows=cm.make(mapper,start,sample.slice(start,stop),labels[start-sample.base:stop-sample.base])
        assert m.statement()==public
        normalized.append((m,rows,public))
    a.output.mkdir(parents=True,exist_ok=True)
    keys=sorted({k for xs in labels for k in xs}|{b"source.verified.interval.missing."})
    results={}
    for mode in a.modes:
        archive=svc.Archive(mode,mapper,Random(0x4e504c47),start=sample.base,raw_view=(sample.tree,raw))
        receipts,journals,steps=[],[],[]
        for i,(m,rows,public) in enumerate(normalized):
            tape,journal=archive.ingest(m,rows,public,stride=a.stride)
            path=a.output/f"{mode}-{i}.input"
            path.write_bytes(tape)
            receipt=a.output/f"{mode}-{i}.receipt"
            steps.append(prove(a.host,a.images/"checkpoint_step.bin",ids["step"],path,receipt,journal,[source[i]]))
            receipts.append(receipt)
            journals.append(journal)
        base=pack(">Q",sample.base)+sample.tree.at(sample.base).root
        path=a.output/f"{mode}-chain.input"
        path.write_bytes(bytes([mode])+base+pack("<I",len(journals))+b"".join(journals))
        journal=b"CPSPAN01"+mapper+bytes([mode])+base+archive.state.encode()
        receipt=a.output/f"{mode}-chain.receipt"
        stats=prove(a.host,a.images/"checkpoint_interval.bin",ids["interval"],path,receipt,journal,receipts)
        span=verified_interval(a.host,ids["interval"],receipt,mapper,mode)
        assert span.start==sample.base and span.end==archive.state and span.raw_at_start==base[8:]
        rejected(svc.verified_aggregate,a.host,ids["interval"],receipt,mapper,mode)
        reads=positions=extensions=0
        for pin in range(sample.base,end+1):
            head=sample.tree.at(pin).root
            verify_consistency(pin,sample.end,head,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),pin))
            for j in range(sample.base,pin):
                payload,proof=archive.position(pin,j)
                assert svc.read_position(pin,head,j,payload,proof)==raw[j]
                positions+=1
            for j in range(sample.base,pin+1):
                verify_consistency(j,pin,sample.tree.at(j).root,head,archive.extension(j,pin))
                extensions+=1
            for key in keys:
                for lo,hi in {(sample.base,pin),((sample.base+pin)//2,pin),(pin,pin)}:
                    truth=tuple((j,raw[j]) for j in range(lo,hi) if key in labels[j-sample.base])
                    for last in (False,True):
                        wire=cold.encode(archive,pin,key,lo,hi,last)
                        assert read_interval(archive.p,mode,span,pin,head,key,lo,hi,last,wire)==(truth[-1:] if last else truth)
                        if pin==sample.base:
                            rejected(read_interval,archive.p,mode,span,pin,head,key,sample.base-1,pin,last,wire)
                        reads+=1
        results[mode]=dict(steps=steps,chain=stats,reads=reads,positions=positions,extensions=extensions,
                           balanced_height=archive.index.top.rank if mode in (7,9) else None)
        report=dict(corpus=sha256(data).hexdigest(),certified_interval=[sample.base,end],keys=len(keys)-1,images=ids,results=results)
        (a.output/"verified.json").write_text(json.dumps(report,indent=2)+"\n")
        print(mode,reads,positions,extensions,stats["seconds"],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","images","output"):
        p.add_argument(name,type=Path)
    p.add_argument("blocks",nargs="+",type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--stride",type=int)
    p.add_argument("--modes",nargs="+",type=int,choices=(4,5,6,7,9),default=(7,))
    main(p.parse_args())
