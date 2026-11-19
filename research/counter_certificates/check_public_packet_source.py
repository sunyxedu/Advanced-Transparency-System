"""Certify the official mapper on a contiguous block of a publicly signed checksum-log prefix."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from time import perf_counter

from check_ct_certified_service import policy
from check_public_directory_work import source_journal
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency


def check(a):
    raw_file=a.corpus.read_bytes()
    subprocess.run([a.verifier,"verify-prefix"],input=raw_file,capture_output=True,check=True)
    records=[b64decode(s,validate=True) for s in json.loads(raw_file)["Texts"]]
    end=a.start+a.count
    assert 0<=a.start<end<=len(records) and a.count>0
    tree=Directory(TreeHash,True)
    for raw in records:
        tree.append_leaf(TreeHash.leaf(raw))
    cut=tree.at(end)
    bridge=consistency_path(tree.at(len(records)),end)
    verify_consistency(end,len(records),cut.root,tree.root(),bridge)
    raw=records[a.start:end]
    mapper=sha256(a.wasm.read_bytes()).digest()
    with policy(a.reader,a.wasm,mapper) as project:
        labels=project(raw)
    expected=source_journal(mapper,raw,labels)
    input_bytes=len(raw).to_bytes(4,"little")+b"".join(len(r).to_bytes(4,"little")+r for r in raw)
    a.output.mkdir(parents=True,exist_ok=True)
    path=a.output/"original.input"
    path.write_bytes(input_bytes)
    (a.output/"original.expected").write_bytes(expected)
    image=a.image_id.read_text().strip()
    proof=a.output/"original.receipt"
    def verify(receipt):
        journal=a.output/"original.detached"
        subprocess.run([a.host,"verify",image,receipt,journal],capture_output=True,check=True)
        assert journal.read_bytes()==expected
    report=a.output/"source-proof.json"
    stats={}
    if proof.exists():
        verify(proof)
        if report.exists():
            prior=json.loads(report.read_bytes())
            assert prior["receipt_sha256"]==sha256(proof.read_bytes()).hexdigest()
            stats={k:prior[k] for k in ("seconds","prover") if k in prior}
    else:
        temp=a.output/"original.partial-receipt"
        started=perf_counter()
        res=subprocess.run([a.host,"prove",a.program,path,temp,"succinct"],capture_output=True,text=True,check=True)
        stats=dict(seconds=perf_counter()-started,prover=res.stdout.strip())
        verify(temp)
        temp.replace(proof)
    info=dict(start=a.start,end=end,public_checked=len(records),corpus_sha256=sha256(raw_file).hexdigest(),
              public_prefix_root=tree.root().hex(),raw_prefix_at_end=cut.root.hex(),prefix_bridge=[s.hex() for s in bridge],
              source_image=image,policy=mapper.hex(),receipt_sha256=sha256(proof.read_bytes()).hexdigest(),
              receipt_bytes=proof.stat().st_size,incidences=sum(len(set(row)) for row in labels),**stats)
    report.write_text(json.dumps(info,indent=2)+"\n")
    print(json.dumps(info),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","program","image_id","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--start",default=0,type=int)
    p.add_argument("--count",default=16,type=int)
    check(p.parse_args())
