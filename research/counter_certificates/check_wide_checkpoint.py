"""Check the full 64-bit arithmetic boundary and certify a real high-position CT interval."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess

from check_checkpoint_service import prove
from check_ct_certified_service import policy
import checkpoint_manifest as cm
import checkpoint_overlay as overlay
import checkpoint_service as svc
import checkpoint_wire as wire
import ct_public_interval as ct
from ct_cold_disclosure import TreeHash
import nested_binary_control as binary
import nested_postings as hist
import nested_terminal as terminal
from rfc_catalog_query import verify_consistency
import rfc_interval_store as interval
import rfc_source_batch as batches
import single_posting_merkle as merkle


def execute(host,program,path,out,expected,*receipts):
    proc=subprocess.run([host,"execute",program,path,out,*receipts],capture_output=True,text=True,check=True)
    assert out.read_bytes()==expected
    return proc.stdout.strip()


def max_counter(a, ids, mapper, incoming, names):
    base=(1<<64)-3
    peaks=tuple(sha256(i.to_bytes(3,"big")).digest() for i in range(base.bit_count()))
    tree=interval.Archive(base,peaks,incoming)
    records=interval.Records(base,incoming)
    m,nodes=cm.make(mapper,base,incoming,names)
    raw_path=a.output/"u64-source.input"
    raw_path.write_bytes(cm.raw_input(base,incoming))
    execute(a.host,a.mapper,a.output/"u64-source.input",a.output/"u64-source.journal",m.statement())
    for mode in (4,5,6):
        model=svc.Archive(mode,mapper,raw_view=(tree,records),start=base)
        tape,journal=model.ingest(m,nodes,m.statement())
        assert model.state.size==(1<<64)-1
        path=a.output/f"u64-{mode}.input"
        path.write_bytes(tape)
        execute(a.host,a.images/"checkpoint_work.bin",path,a.output/f"u64-{mode}.journal",b"CPWORK01"+m.statement()+journal)
    # Conditional old input at the arithmetic boundary. No historical receipt is claimed for this synthetic state.
    count=1<<63
    old=terminal.Item(count,255,hist.Ref(0,count-1,count,sha256(b"old history").digest()),sha256(b"old cut").digest())
    key=7
    for hit in (True,False):
        k=key if hit else 11
        child=hist.Node.single(base,TreeHash.leaf(incoming[0]))
        forest=batches.build_roots([TreeHash.leaf(incoming[0])],batches.phase(base,1))
        source=cm.Manifest(mapper,base,1,forest,((k,child.ref),))
        previous=svc.State(base,tree.at(base).root,merkle.leaf(key,binary.head(old)).digest)
        tape=wire.prefix(4,previous,source,peaks,source.statement())
        if hit:
            op=terminal.Update((old,),b"\0",bytes((0,0,1)))
            cut=b"\4"+pack(">I",0)
            final=merkle.leaf(k,binary.head(terminal.append(old,child.ref,op))).digest
            assert terminal.append(old,child.ref,op).height==256
        else:
            op=terminal.Update((),b"",b"\0")
            cut=b"\2"+key.to_bytes(32,"big")+binary.head(old).encode()[1:]
            value=merkle.leaf(k,binary.head(terminal.one(child.ref))).digest
            bit=256-(key^k).bit_length()
            final=merkle.lift(k,bit,value,previous.mapping)
        wire.shared_joint(tape,cut,[(old if hit else None,op)])
        after=svc.State(base+1,tree.at(base+1).root,final)
        path=a.output/f"large-head-{int(hit)}.input"
        path.write_bytes(tape)
        expected=b"CPWORK01"+source.statement()+svc.statement(mapper,4,previous,after)
        execute(a.host,a.images/"checkpoint_work.bin",path,path.with_suffix(".journal"),expected)
    return dict(upper_reached=(1<<64)-1,conditional_prior_key_count=count,conditional_prior_height=255)


def check(a):
    data=json.loads(a.corpus.read_bytes())
    old,new,peaks,raw=ct.verify(data)
    base=data["Base"]
    assert len(raw)==2 and base>=1<<31
    ids=json.loads((a.images/"images.json").read_bytes())
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex()==ids["policy"]
    a.output.mkdir(parents=True,exist_ok=True)
    with policy(a.reader,a.wasm,mapper) as project:
        labels=project(raw)
    extra=max_counter(a,ids,mapper,raw,labels)
    src,nodes=cm.make(mapper,base,raw,labels)
    path=a.output/"real-source.input";path.write_bytes(cm.raw_input(base,raw))
    execute(a.host,a.mapper,path,path.with_suffix(".journal"),src.statement())
    tree=interval.Archive(base,peaks,raw)
    assert tree.at(base).root==old and tree.at(base+2).root==new
    model=svc.Archive(5,mapper,raw_view=(tree,interval.Records(base,raw)),start=base)
    tape,statement=model.ingest(src,nodes,src.statement())
    step=a.output/"real-step.input";step.write_bytes(tape)
    execute(a.host,a.images/"checkpoint_work.bin",step,step.with_suffix(".work"),b"CPWORK01"+src.statement()+statement)
    stats={}
    if a.prove:
        source_receipt=a.output/"source.receipt"
        stats["source"]=prove(a.host,a.mapper,ids["source"],path,source_receipt,src.statement(),[])
        receipt=a.output/"step.receipt"
        stats["step"]=prove(a.host,a.images/"checkpoint_step.bin",ids["step"],step,receipt,statement,[source_receipt])
        begin=pack(">Q",base)+old
        chain=a.output/"interval.input"
        chain.write_bytes(b"\5"+begin+pack("<I",1)+statement)
        span=a.output/"interval.receipt"
        expected=b"CPSPAN01"+mapper+b"\5"+begin+model.state.encode()
        stats["interval"]=prove(a.host,a.images/"checkpoint_interval.bin",ids["interval"],chain,span,expected,[receipt])
        trusted=overlay.verified_interval(a.host,ids["interval"],span,mapper,5)
        assert trusted.start==base and trusted.raw_at_start==old and trusted.end==model.state
    queries=positions=0
    keys=sorted({k for row in labels for k in row}|{b"high-position.absent."})
    for pin in range(base,base+3):
        root=tree.at(pin).root
        verify_consistency(base,pin,old,root,model.extension(base,pin))
        verify_consistency(pin,base+2,root,new,model.extension(pin,base+2))
        for i in range(base,pin):
            record,proof=model.position(pin,i)
            assert svc.read_position(pin,root,i,record,proof)==raw[i-base]
            positions+=1
        for k in keys:
            for low in range(base,pin+1):
                expected=tuple((i,raw[i-base]) for i in range(low,pin) if k in labels[i-base])
                for latest in (False,True):
                    e=model.evidence(pin,k,low,pin,latest)
                    assert svc.read(model.p,5,model.state,pin,root,k,low,pin,latest,e)==(expected[-1:] if latest else expected)
                    queries+=1
    result=dict(covered=(base,base+2),operator_final=data["SignedHead"]["tree_size"],starting_peaks=len(peaks),
                raw_nodes_retained=len(tree.nodes),queries=queries,positions=positions,proofs=stats,
                source_image=ids["source"],**extra)
    (a.output/("verified.json" if a.prove else "execution.json")).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("corpus","reader","wasm","host","mapper","images","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--prove",action="store_true")
    check(p.parse_args())
