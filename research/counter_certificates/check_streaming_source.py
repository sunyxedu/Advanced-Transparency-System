"""Compare exact raw mapper journals while changing only how their emitted keys are grouped."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from check_checkpoint_service import prove
from check_ct_certified_service import policy
import checkpoint_manifest as cm
from rfc_catalog_query import consistency_path,verify_consistency
import rfc_source_batch as batches
from source_key_classes import Dictionary,checked,partition,source_input
from source_public_sample import load


def check(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log if a.ct else None)
    base=sample.base if a.start is None else a.start
    end=base+a.count
    mapper=sha256(a.wasm.read_bytes()).digest()
    tree=sample.tree
    block=sample.slice(base,end)
    with policy(a.reader,a.wasm,mapper) as project:
        labels=[]
        for i in range(0,len(block),256):
            labels.extend(project(block[i:i+256]))
    m,_=cm.make(mapper,base,block,labels)
    journal=m.statement()
    assert batches.append(base,tree.at(base).root,cm.starting_peaks(tree,base),len(block),
                          batches.phase(base,len(block)),m.roots)==tree.at(end).root
    root=tree.at(sample.end).root
    verify_consistency(end,sample.end,tree.at(end).root,root,consistency_path(tree.at(sample.end),end))
    a.output.mkdir(parents=True,exist_ok=True)
    (a.output/"source.expected").write_bytes(journal)
    program=a.images/"checkpoint_classes.compact.bin"
    image=(a.images/"source.id").read_text().strip()
    def execute(name,binary,tape,*,invalid=False):
        path=a.output/(name+".input")
        out=a.output/(name+".executed")
        path.write_bytes(tape)
        proc=subprocess.run([a.host,"execute",binary,path,out],capture_output=True,text=True)
        if invalid:
            assert proc.returncode!=0,"unexpectedly accepted an inconsistent source witness"
            return
        if proc.returncode:
            raise RuntimeError(proc.stderr[-1600:])
        assert out.read_bytes()==journal
        return dict(execution=proc.stdout.strip(),input_bytes=len(tape))
    plain=partition(labels,identity=True)
    grouped=partition(labels)
    _,stats=checked(mapper,base,block,labels,grouped)
    modes={}
    modes["stock"]=execute("stock",a.stock/"checkpoint-source.compact.bin",cm.raw_input(base,block))
    modes["classes"]=execute("source",program,source_input(base,block,grouped))
    modes["single_keys"]=(modes["classes"] if plain==grouped else
                          execute("single_keys",program,source_input(base,block,plain)))
    if a.reject:
        execute("trailing",program,source_input(base,block,grouped)+bytes(1),invalid=True)
        existing=set(grouped.keys)
        unused=next(k for i in range(len(existing)+1) if (k:=f"unused-source-slot-{i}".encode()) not in existing)
        keys=tuple(sorted((*existing,unused)))
        execute("unused",program,source_input(base,block,Dictionary(keys,tuple(range(len(keys))))),invalid=True)
        if len(set(grouped.classes))>1:
            execute("partial",program,source_input(base,block,Dictionary(grouped.keys,(0,)*len(grouped.keys))),invalid=True)
    result=dict(corpus_hash=sha256(data).hexdigest(),records_verified=len(sample.rows),sample_base=sample.base,root=root.hex(),
                base=base,count=a.count,root_at_end=tree.at(end).root.hex(),policy=mapper.hex(),source_image=image,
                groups=len(grouped.keys),incidences=stats["incidences"],stats=stats,modes=modes,
                stock_image=(a.stock/"source.id").read_text().strip(),execution=modes["classes"]["execution"])
    if a.prove:
        proof=a.output/"source.receipt"
        extra=prove(a.host,program,image,a.output/"source.input",proof,journal,[])
        result.update(**extra,receipt_hash=extra["sha256"])
    (a.output/"source.json").write_text(json.dumps(result,indent=2)+"\n")
    print(base,a.count,stats,{k:v["execution"] for k,v in modes.items()},result.get("seconds"),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","stock","images","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--start",type=int)
    p.add_argument("--count",type=int,required=True)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--prove",action="store_true")
    p.add_argument("--reject",action="store_true")
    check(p.parse_args())
