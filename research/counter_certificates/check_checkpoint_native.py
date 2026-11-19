"""Build a native paired benchmark corpus with the exact endpoints already checked in the RISC-V guest."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import platform
from random import Random
from statistics import median
from struct import pack
import subprocess
import sys

import checkpoint_manifest as cm
import checkpoint_service as svc
from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


NAMES={4:"compact-joint",5:"bucket-buffered",6:"bucket-binary"}


def check(a):
    data=a.corpus.read_bytes()
    verifier=[sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(verifier,input=data,check=True,capture_output=True)
    work=json.loads((a.work/"work.json").read_bytes())
    assert work["corpus"]==sha256(data).hexdigest() and work["block"]==16
    first,end=work["from_raw"],work["to_raw"]
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex()==work["mapper"]
    raw=[b64decode(v,validate=True) for v in json.loads(data)["Texts"]]
    tree=Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    assert tree.root().hex()==work["raw_root"]
    labels=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,end,256):
            labels.extend(project(raw[i:min(end,i+256)]))
    cases={(r["start"],r["mode"]):r for r in work["cases"]}
    models={mode:svc.Archive(mode,mapper,Random(0x4e504c47),raw_view=(tree,raw)) for mode in NAMES}
    a.output.mkdir(parents=True,exist_ok=True)
    file=a.output/"workload.bin"
    with file.open("wb") as dst:
        dst.write(b"CPNAT001"+pack("<I",(end-first)//16))
        for i in range(0,end,16):
            m,nodes=cm.make(mapper,i,raw[i:i+16],labels[i:i+16])
            public=m.statement()
            if i>=first:
                dst.write(public+bytes([len(models)]))
            for mode,model in models.items():
                tape,out=model.ingest(m,nodes,public)
                if i<first:
                    continue
                assert len(tape)==cases[i,NAMES[mode]]["witness_bytes"]
                if i in (first,end-16):
                    fixture=a.work/f"block-{i}"
                    assert tape==(fixture/(NAMES[mode]+".input")).read_bytes()
                    assert out==(fixture/(NAMES[mode]+".expected")).read_bytes()
                dst.write(bytes([mode])+pack("<I",len(tape))+tape+out)
    result=subprocess.run([a.binary,file,str(a.rounds)],check=True,capture_output=True,text=True)
    totals={name:[] for name in NAMES.values()}
    for line in result.stdout.splitlines():
        r,mode,ns=map(int,line.split())
        samples=totals[NAMES[mode]]
        assert r==len(samples)+1
        samples.append(ns)
    assert all(len(v)==a.rounds for v in totals.values())
    info=dict(corpus=work["corpus"],workload=sha256(file.read_bytes()).hexdigest(),native=sha256(a.binary.read_bytes()).hexdigest(),
              machine=platform.machine(),start=first,end=end,batches=(end-first)//16,rounds=a.rounds,
              workload_scope="native execution of stateless directory predicate; all source assumptions explicitly compared",
              times_ns=totals,median_ns={k:median(v) for k,v in totals.items()})
    (a.output/"native.json").write_text(json.dumps(info,indent=2)+"\n")
    print(json.dumps(info["median_ns"]),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","work","binary","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--rounds",type=int,default=15)
    check(p.parse_args())
