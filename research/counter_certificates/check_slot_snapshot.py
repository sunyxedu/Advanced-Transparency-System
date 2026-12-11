"""Compare the snapshot/delta VM with independently constructed original histories and detached openings."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import pack
import subprocess
from types import SimpleNamespace

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_prover_memory import measure
from check_vindex_history import rejected
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import fork_checkpoint as fork
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_interval_store import Records
import slot_snapshot as slot
from source_public_sample import load
import view_certificate as pair


def exercise(a):
    sample=load(a.corpus.read_bytes(),a.verifier,a.ct_log) if a.corpus else None
    rng=Random(187)
    if sample:
        assert sample.base==0 and a.cuts[-1]<=sample.end
        policy_id=sha256(a.wasm.read_bytes()).digest()
        with policy(a.reader,a.wasm,policy_id) as project:
            names=[]
            for i in range(0,a.cuts[-1],256):
                names.extend(project(sample.slice(i,min(a.cuts[-1],i+256))))
        raw,tree=sample.rows,sample.tree
    else:
        policy_id=sha256(b"local position stream").digest()
        keys=[f"slot-key-{i}".encode() for i in range(73)]
        raw=tuple(i.to_bytes(8,"big") for i in range(a.cuts[-1]))
        names=[[] if i%37==0 else [keys[0],*rng.sample(keys[1:],rng.randrange(8))] for i in range(len(raw))]
        tree=Directory(TreeHash,True)
        for r in raw:tree.append_leaf(TreeHash.leaf(r))
    model=slot.Archive(policy_id,a.page_size)
    image=(a.images/"view.id").read_text().strip()
    program=a.images/"checkpoint_view.bin"
    chain=fork.EMPTY_CHAIN
    frames=[];expected_rows=0
    hashes={i:TreeHash.leaf(v) for i,v in enumerate(raw[:a.cuts[-1]])}
    for e,(start,end) in enumerate(zip([0]+a.cuts,a.cuts),1):
        m,nodes=manifest.make(policy_id,start,raw[start:end],names[start:end])
        chain=fork.append(chain,m.statement())
        leaves=[hashes[i] for i in range(start,end)]
        delta=model.update(m,nodes,leaves,a.stride)
        frames.append(pair.frame(m,12,pack(">I",a.stride or 0)+delta))
        expected_rows+=sum(f.count for _,f in m.rows)
        assert model.rebuilt_keys<=2*expected_rows and model.pending<max(1,len(model.base.keys))
    n,epochs=model.size,len(a.cuts)
    src=fork.source_journal(policy_id,n,epochs,chain)
    expected=b"CPVIEW01"+src+model.journal()
    a.output.mkdir(exist_ok=True,parents=True)
    tape=a.output/"all.input";tape.write_bytes(pair.session_input(frames))
    journal=a.output/"actual.journal"
    result=subprocess.run([a.host,"execute",program,tape,journal],capture_output=True,text=True)
    if result.returncode:raise RuntimeError(result.stderr[-2000:])
    assert journal.read_bytes()==expected
    if not sample:
        bad=a.output/"invalid.input"
        for trial in (tape.read_bytes()[:-2],pair.session_input([*frames[:-1],frames[-1]+b"\0"])):
            bad.write_bytes(trial)
            reject=subprocess.run([a.host,"execute",program,bad,a.output/"invalid.journal"],capture_output=True)
            assert reject.returncode!=0
    peaks=tuple(v for _,v,_ in model.peaks)
    metrics={}
    receipt=None
    if a.prove or a.measure:
        assert sample and a.source_images and a.sources
        if a.measure:
            folder=a.output/"measurement"
            measure(SimpleNamespace(host=a.host,program=program,input=tape,journal=journal,output=folder,
                                    sources=[],image=image,sample_ms=500))
            receipt=folder/"measured.receipt"
            metrics=json.loads((folder/"memory.json").read_bytes())
        else:
            receipt=a.output/"view.receipt"
            metrics=prove(a.host,program,image,tape,receipt,expected,[])
        source=a.sources/str(epochs)/"source.receipt"
        source_id=(a.source_images/"source.id").read_text().strip()
        head=slot.certified(a.host,source_id,image,source,receipt,policy_id,peaks)
    else: head=slot.joined(src,expected,policy_id,peaks)
    assert head.raw==tree.at(n).root and (head.base_end,head.keys)==(model.base_end,len(model.base.keys))
    if sample: verify_consistency(n,sample.end,head.raw,tree.at(sample.end).root,consistency_path(tree.at(sample.end),n))
    delta=slot.delta_service(model,tree,Records(0,raw))
    keys=sorted({k for xs in names for k in xs})
    if a.key_limit and len(keys)>a.key_limit:
        keys=sorted(keys,key=lambda k:sha256(b"paired-cold-query-v1"+k).digest())[:a.key_limit]
    keys.append(b"never-seen-full-wire.")
    sizes=[];shared=0
    pins=sorted({0,n,head.base_end,*a.cuts,*(n*i//16 for i in range(17))})
    for pin in pins:
        cutoff=tree.at(pin).root
        for k in keys:
            for lo in sorted({0,pin//2,pin}):
                truth=tuple((i,raw[i]) for i in range(lo,pin) if k in names[i])
                for latest in (False,True):
                    packet=slot.encode(model,delta,pin,k,lo,pin,latest,hashes.__getitem__)
                    got=slot.read(delta.p,head,pin,cutoff,k,lo,pin,latest,packet)
                    assert got==(truth[-1:] if latest else truth)
                    sizes.append(len(packet)-sum(len(v) for _,v in got))
                    if lo<head.base_end<pin:shared+=1
    result=dict(size=n,associations=expected_rows,keys=len(model.slots),base_keys=head.keys,base_end=head.base_end,
                pending=model.pending,full_rebuilds=model.rebuilds,total_keys_scanned=model.rebuilt_keys,
                heads_routed_into_delta=model.delta_heads,query_checks=len(sizes),two_region_questions=shared,
                median_nonpayload_bytes=median(sizes),witness_bytes=tape.stat().st_size,page_size=model.cap,
                source_and_view_proved=receipt is not None,metrics=metrics,execution=result.stdout.strip(),image=image)
    (a.output/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("host","images","output"):p.add_argument(f,type=Path)
    for f in ("verifier","corpus","reader","wasm","source-images","sources"):
        p.add_argument("--"+f,type=Path)
    p.add_argument("--ct-log",choices=("argon","sabre"))
    p.add_argument("--cuts",type=int,nargs="+",required=True)
    p.add_argument("--stride",type=int)
    p.add_argument("--page-size",type=int,default=16)
    p.add_argument("--key-limit",type=int)
    g=p.add_mutually_exclusive_group()
    g.add_argument("--prove",action="store_true")
    g.add_argument("--measure",action="store_true")
    opt=p.parse_args()
    if not opt.cuts or not all(a<b for a,b in zip([0]+opt.cuts,opt.cuts)):p.error("need strictly increasing original endpoints")
    if opt.corpus and not all((opt.verifier,opt.reader,opt.wasm)):p.error("missing original source or policy")
    print(json.dumps(exercise(opt),indent=2))
