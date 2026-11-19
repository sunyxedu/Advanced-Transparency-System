"""Measure the distribution of identical original-position lists on independently signed public logs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_ct_certified_service import policy
import checkpoint_manifest as cm
from source_key_classes import partition,checked
from source_public_sample import load


def study(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log if a.ct else None)
    start=sample.base if a.start is None else a.start
    end=sample.end if a.stop is None else a.stop
    assert sample.base<=start<end<=sample.end
    mapper=sha256(a.wasm.read_bytes()).digest()
    labels=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(start,end,256):
            labels.extend(project(sample.slice(i,min(end,i+256))))
    profiles=[]
    for size in a.sizes:
        cases=[]
        for i in range(start,end,size):
            stop=min(end,i+size)
            rows=labels[i-start:stop-start]
            d=partition(rows)
            m,s=checked(mapper,i,sample.slice(i,stop),rows,d)
            expected,_=cm.make(mapper,i,sample.slice(i,stop),rows)
            assert m==expected
            cases.append(dict(start=i,count=stop-i,extra_dictionary_bytes=len(d.wire()),**s))
        fields=("keys","classes","incidences","class_rows","atom_hashes","join_hashes","extra_dictionary_bytes")
        totals={f:sum(row[f] for row in cases) for f in fields}
        profiles.append(dict(size=size,cases=cases,totals=totals,sharing_blocks=sum(v["keys"]>v["classes"] for v in cases)))
    out=dict(corpus=sha256(data).hexdigest(),mapper=mapper.hex(),start=start,end=end,profiles=profiles)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(out,separators=(",",":"))+"\n")
    print([(s["size"],s["sharing_blocks"],s["totals"]) for s in profiles],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--start",type=int)
    p.add_argument("--stop",type=int)
    p.add_argument("--sizes",nargs="+",type=int,default=(16,64,256))
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    study(p.parse_args())
