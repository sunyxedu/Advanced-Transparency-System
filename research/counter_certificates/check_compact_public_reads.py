"""Price detached cold responses against all three final roots checked by the matched directory guest."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from time import perf_counter_ns

import cbor2
from check_ct_certified_service import policy
from check_public_directory_work import wire
import checkpoint_manifest as cm
import checkpoint_service as svc
import compact_checkpoint_query as compact
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


NAMES = {4:"compact-joint",5:"bucket-buffered",6:"bucket-binary"}


def check(a):
    data = a.corpus.read_bytes()
    verify = ([sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"])
    subprocess.run(verify,input=data,check=True,capture_output=True)
    meter = json.loads((a.work/"work.json").read_bytes())
    start, end = meter["from_raw"],meter["to_raw"]
    assert sha256(data).hexdigest() == meter["corpus"]
    raw = [b64decode(v,validate=True) for v in json.loads(data)["Texts"]]
    tree = Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex() == meter["mapper"] and tree.root().hex() == meter["raw_root"]
    labels,positions = [],{}
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,end,256):
            labels.extend(project(raw[i:min(end,i+256)]))
    for i,names in enumerate(labels):
        for k in set(names):
            positions.setdefault(k,[]).append(i)
    models = {m:svc.Archive(m,mapper,Random(0x4e504c47),raw_view=(tree,raw)) for m in NAMES}
    for i in range(0,end,16):
        block,tags=raw[i:i+16],labels[i:i+16]
        manifest,payloads=cm.make(mapper,i,block,tags)
        public = manifest.statement()
        for m,model in models.items():
            _,statement=model.ingest(manifest,payloads,public)
            if i+16 == end:
                assert statement==(a.work/f"block-{i}"/(NAMES[m]+".expected")).read_bytes()
    past = sorted(k for k,v in positions.items() if v[0] < start)
    keys = {b"checkpoint-work.absent.",max(past,key=lambda k:bisect_left(positions[k],start)),*past[::max(1,len(past)//9)]}
    cases=[]
    metrics=defaultdict(list)
    for n in sorted({0,max(0,start-1),start,min(end,start+1),(start+end)//2,end-1,end}):
        origin=tree.at(n).root
        for key in sorted(keys):
            loc=positions.get(key,[])
            for lo in {0,n//2,n}:
                vals=loc[bisect_left(loc,lo):bisect_left(loc,n)]
                for latest in (False,True):
                    truth=tuple((j,raw[j]) for j in (vals[-1:] if latest else vals))
                    kind=("empty-window" if lo==n else "empty-answer" if not truth else "latest-hit" if latest else "complete-hit")
                    packets={}
                    payload=sum(len(v) for _,v in truth)
                    for m,model in models.items():
                        original=model.evidence(n,key,lo,n,latest)
                        packet=compact.encode(model,n,key,lo,n,latest)
                        previous_packet=compact.encode(model,n,key,lo,n,latest,version=1)
                        assert compact.read(model.p,m,model.state,n,origin,key,lo,n,latest,packet)==truth
                        assert len(packet)<=len(previous_packet)
                        if packet!=previous_packet:
                            assert compact.read(model.p,m,model.state,n,origin,key,lo,n,latest,previous_packet)==truth
                        packets[m]=packet
                        for metric,value in (("wire",len(packet)),("overhead",len(packet)-payload),
                                             ("unconditioned",len(previous_packet)),("saved",len(previous_packet)-len(packet)),
                                             ("previous",len(cbor2.dumps(wire(original),canonical=True)))):
                            metrics[m,kind,metric].append(value)
                    cases.append((kind,n,origin,key,lo,latest,truth,packets))
    order=list(range(len(cases)))
    for trial in range(a.rounds):
        Random(9817+trial).shuffle(order)
        for rank,idx in enumerate(order):
            kind,n,origin,key,lo,latest,truth,packets=cases[idx]
            modes=list(NAMES)
            shift=(rank+trial)%len(modes)
            for m in modes[shift:]+modes[:shift]:
                model=models[m]
                begin=perf_counter_ns()
                value=compact.read(model.p,m,model.state,n,origin,key,lo,n,latest,packets[m])
                elapsed=perf_counter_ns()-begin
                assert value==truth
                metrics[m,kind,"verification_ns"].append(elapsed)
    result = {}
    for m,name in NAMES.items():
        result[name]={}
        for kind in ("empty-window","empty-answer","latest-hit","complete-hit"):
            if not metrics[m,kind,"wire"]:
                continue
            result[name][kind]={k:median(metrics[m,kind,k]) for k in ("wire","overhead","previous","unconditioned","verification_ns")}
            result[name][kind]["cases"]=len(metrics[m,kind,"wire"])
            saved=metrics[m,kind,"saved"]
            result[name][kind].update(improved=sum(v>0 for v in saved),total_saved=sum(saved),largest_saving=max(saved))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(dict(corpus=meter["corpus"],block_window=(start,end),cases=len(cases),
                                        rounds=a.rounds,verified_directory_image=meter["work_image"],
                                        implementation="single Python process; verified receipt and operator pin outside timed range",
                                        results=result),indent=2)+"\n")
    print(json.dumps({name:results["empty-answer"] for name,results in result.items()}),flush=True)


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","work","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--rounds",type=int,default=3)
    check(p.parse_args())
