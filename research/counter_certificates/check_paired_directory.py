"""Verify two ordinary receipts, the signed original checkpoint and detached historical answers for both view types."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import subprocess
from types import SimpleNamespace

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_integrated_service import Reference
from check_merkle_square_public import build
from check_prover_memory import measure
from check_recursive_checkpoint import Instrumented
from check_vindex_history import rejected
from checkpoint_buffer import compact_ref
import checkpoint_manifest as cm
import checkpoint_service as service
import checkpoint_wire
import compact_checkpoint_query as cold
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import fork_checkpoint as fork
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency,verify_inclusion
from rfc_interval_store import Records
import source_refinement
from source_public_sample import load
import view_certificate as pair


def check(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log)
    assert sample.base==0 and a.cuts and a.cuts[-1]<=sample.end and all(x<y for x,y in zip([0]+a.cuts,a.cuts))
    mapper=sha256(a.wasm.read_bytes()).digest()
    source_id=(a.source_images/"source.id").read_text().strip()
    view_id=(a.view_images/"view.id").read_text().strip()
    view_program=a.view_images/"checkpoint_view.bin"
    a.output.mkdir(parents=True,exist_ok=True)
    ref=Reference(build(a,sha256_reference=(a.mode==8))[0],2 if a.mode==8 else 1) if a.mode in (8,10) else None
    arc=None if ref else service.Archive(a.mode,mapper,Random(0xD9),raw_view=(sample.tree,Records(0,sample.rows)))
    if a.mode==9:
        arc.index=Instrumented(arc.p,Random(0xD9))
    frames,labels,counts,results=[],[],[],[]
    chain=fork.EMPTY_CHAIN
    common_seconds=0.0
    previous_source=None
    source_verified=True
    with policy(a.reader,a.wasm,mapper) as project:
        for epoch,(base,end) in enumerate(zip([0]+a.cuts,a.cuts),1):
            records=sample.slice(base,end)
            names=[]
            for i in range(0,len(records),256):
                names.extend(project(records[i:i+256]))
            labels.extend(names)
            m,rows=cm.make(mapper,base,records,names)
            public=m.statement()
            chain=fork.append(chain,public)
            source=fork.source_journal(mapper,end,epoch,chain)
            directory=a.sources/str(epoch)
            source_receipt=directory/"source.receipt"
            if source_receipt.exists():
                assert verified_journal(a.host,source_id,source_receipt)==source
                info=json.loads((directory/"step.json").read_bytes())
                assert (info["base"],info["count"])==(base,end-base)
                common_seconds+=info["prove_seconds"]
            else:
                assert a.work_only or a.execute_live,"missing actual source receipt"
                source_verified=False
            if a.stride:
                groups,opened=source_refinement.open_packets(base,m.count,a.stride,rows)
            else:
                groups,opened=[rows],()
            counts.append(dict(base=base,end=end,source_keys=len(rows),incidences=sum(len(set(v)) for v in names),
                               crossing_nodes=len(opened),cut_heads=sum(map(len,groups))))
            if ref:
                delta=bytearray(pack(">I",a.stride or 0))
                for l,r in opened:
                    delta.extend(compact_ref(l)+compact_ref(r))
                at=base
                for group in groups:
                    stop=min(end,at+(a.stride or end-base))
                    ref.add_rows(at,stop,group)
                    at=stop
                inner=ref.journal(mapper,end,sample.tree.at(end).root)
            else:
                common=checkpoint_wire.prefix(a.mode,arc.state,m,cm.starting_peaks(sample.tree,base),public)
                tap,_=arc.ingest(m,rows,public,stride=a.stride)
                assert tap[:8]==(b"CPWIT002" if a.stride else b"CPWIT001") and tap[8:len(common)]==common[8:]
                delta=tap[len(common):] if a.stride else bytes(4)+tap[len(common):]
                inner=b"CPLIVE01"+mapper+bytes([a.mode])+arc.state.encode()+pack(">I",epoch)
            frames.append(pair.frame(m,a.mode,delta))
            expected=b"CPVIEW01"+source+inner
            paths=[a.output/f"{epoch}.{s}" for s in ("frame","source","expected")]
            for path,value in zip(paths,(frames[-1],public,expected),strict=True):
                path.write_bytes(value)
            if epoch!=len(a.cuts) and not (a.live or a.execute_live):
                previous_source=source
                continue
            receipt=None
            stats={}
            if a.live or a.execute_live:
                name=f"runtime-{view_id}-{a.po2}-{a.schedule}"+("-execute" if a.execute_live else "")
                runtime=a.output/name
                folder=runtime/str(epoch)
                if not (folder/"step.json").exists():
                    action="view-"+("skew-" if a.schedule=="skew" else "")+("execute" if a.execute_live else "prove")
                    command=[a.runner,action,view_program,(a.view_images/"marker").read_text().strip(),str(a.po2),runtime]
                    proc=subprocess.run(command,input=json.dumps([str(p.resolve()) for p in paths])+"\n",text=True,capture_output=True)
                    if proc.returncode:
                        raise RuntimeError(proc.stderr[-2500:])
                assert (folder/"journal").read_bytes()==expected
                stats=json.loads((folder/"step.json").read_bytes())
                assert (stats["base"],stats["count"])==(base,end-base)
                if a.live:
                    receipt=folder/"source.receipt"
            else:
                tape=a.output/"all.input"
                tape.write_bytes(pair.session_input(frames))
                exe=subprocess.run([a.host,"execute",view_program,tape,a.output/"executed.journal"],capture_output=True,text=True)
                if exe.returncode:
                    raise RuntimeError(exe.stderr[-2500:])
                assert (a.output/"executed.journal").read_bytes()==expected
                stats["execution"]=exe.stdout.strip()
                if a.measure:
                    opts=SimpleNamespace(host=a.host,program=view_program,input=tape,journal=paths[2],output=a.output/"measurement",
                                         sources=[],image=view_id,sample_ms=a.sample_ms)
                    measure(opts)
                    receipt=opts.output/"measured.receipt"
                    stats.update(json.loads((opts.output/"memory.json").read_bytes()))
                elif a.prove:
                    receipt=a.output/"view.receipt"
                    stats.update(prove(a.host,view_program,view_id,tape,receipt,expected,[]))
            if receipt:
                head=pair.certified(a.host,source_id,view_id,source_receipt,receipt,mapper,a.mode)
            else:
                head=pair.joined(source,expected,mapper,a.mode)
            other=bytearray(source)
            other[-1]^=1
            rejected(pair.joined,bytes(other),expected,mapper,a.mode)
            if previous_source:
                rejected(pair.joined,previous_source,expected,mapper,a.mode)
            rejected(pair.joined,source,expected,mapper,4 if a.mode!=4 else 9)
            assert head.size==end and head.epochs==epoch and head.raw==sample.tree.at(end).root
            verify_consistency(end,sample.end,head.raw,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),end))
            pins=sorted({0,1,*a.cuts[:epoch],end,*(end*i//16 for i in range(17))})
            keys=sorted({k for xs in labels for k in xs})
            if a.sample_keys is not None and len(keys)>a.sample_keys:
                keys=sorted(keys,key=lambda k:sha256(b"paired-cold-query-v1"+k).digest())[:a.sample_keys]
            keys=sorted({*keys,b"paired-view.absent."})
            cases=[]
            positions=extensions=0
            for pin in pins:
                cut=sample.tree.at(pin)
                verify_consistency(pin,end,cut.root,head.raw,consistency_path(sample.tree.at(end),pin))
                for pos in ({0,pin-1,pin//2} if pin else ()):
                    verify_inclusion(pin,pos,TreeHash.leaf(sample.rows[pos]),cut.root,inclusion_path(cut,pos))
                    positions+=1
                for old in {0,pin//2,pin}:
                    verify_consistency(old,pin,sample.tree.at(old).root,cut.root,consistency_path(cut,old))
                    extensions+=1
                for k in keys:
                    for lo in sorted({0,pin//2,pin}):
                        truth=tuple(i for i in range(lo,pin) if k in labels[i])
                        for latest in (False,True):
                            answer=truth[-1:] if latest else truth
                            cases.append((k,lo,pin,latest,answer))
                            if arc:
                                packet=cold.encode(arc,pin,k,lo,pin,latest)
                                assert cold.read(arc.p,a.mode,head.state,pin,cut.root,k,lo,pin,latest,packet)==tuple((i,sample.rows[i]) for i in answer)
            unique=ref.answers(head.directory_journal,cases,sample.rows) if ref else None
            results.append(dict(size=end,source_and_view_proved=receipt is not None,original_reads=len(cases),
                                raw_positions=positions,raw_extensions=extensions,reference_packets=unique,
                                receipt=None if receipt is None else str(receipt.resolve()),metrics=stats))
            previous_source=source
    report=dict(corpus_sha256=sha256(data).hexdigest(),signed_end=sample.end,source_image=source_id,view_image=view_id,
                source_prefixes_verified=source_verified,source_seconds_common=common_seconds,policy=mapper.hex(),mode=a.mode,
                stride=a.stride,sample_keys=a.sample_keys,cuts=counts,checkpoints=results,
                operations={f"{d}-{k}":v for (d,k),v in arc.index.counts.items()} if a.mode==9 else None)
    (a.output/"result.json").write_text(json.dumps(report,indent=2)+"\n")
    print(a.mode,a.cuts[-1],results[-1]["source_and_view_proved"],results[-1]["original_reads"],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("verifier","corpus","reader","wasm","host","source_images","sources","view_images","output"):
        p.add_argument(f,type=Path)
    p.add_argument("--cuts",nargs="+",type=int,required=True)
    p.add_argument("--stride",type=int)
    p.add_argument("--ct-log",choices=("argon","sabre"))
    p.add_argument("--mode",type=int,choices=(4,5,6,7,8,9,10),required=True)
    group=p.add_mutually_exclusive_group()
    for f in ("prove","measure","live","execute-live","work-only"):
        group.add_argument("--"+f,action="store_true")
    p.add_argument("--upstream",type=Path)
    p.add_argument("--go",type=Path,default=Path("/usr/local/go/bin/go"))
    p.add_argument("--runner",type=Path)
    p.add_argument("--po2",type=int,default=19)
    p.add_argument("--schedule",choices=("binary","skew"),default="binary")
    p.add_argument("--sample-ms",type=int,default=500)
    p.add_argument("--sample-keys",type=int)
    a=p.parse_args()
    if a.stride is not None and not 0<a.stride<1<<32: p.error("stride must be a positive 32-bit integer")
    if a.mode in (8,10) and a.upstream is None: p.error("missing original MerkleSquare checkout")
    if a.sample_keys is not None and a.sample_keys<1: p.error("positive number of sampled keys required")
    if (a.live or a.execute_live) and a.runner is None: p.error("missing live prefix runner")
    check(a)
