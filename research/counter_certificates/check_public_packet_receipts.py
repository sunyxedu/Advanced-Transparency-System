"""Prove preselected real block transitions and discharge the diagnostic's explicit raw-source assumption."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from time import perf_counter

from check_ct_balance_log import raw_block
from check_ct_certified_service import policy
from check_public_directory_work import source_journal
from ct_balance_log import Archive as Single, GENESIS
from ct_packet_log import Archive as Packets


def check(a):
    corpus = a.corpus.read_bytes()
    subprocess.run([a.verifier,"verify-prefix"],input=corpus,capture_output=True,check=True)
    expected = json.loads((a.matched/"matched.json").read_bytes())
    assert expected["corpus"]==sha256(corpus).hexdigest()
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex()==expected["mapper"]
    image_id = a.image_id.read_text().strip()
    block = expected["block"]
    starts = [v-expected["window"] for v in expected["cuts"]]
    assert len(starts)==2
    selected = {0,*starts}
    n = max(selected)+block
    rows = [b64decode(x,validate=True) for x in json.loads(corpus)["Texts"][:n]]
    controls = {"single":Single(1,mapper,merkle=True),"fused":Packets(
        expected["bits"],tuple(expected["bases"]),mapper,greedy=True,block_root=True,splice=True,fuse=True)}
    claims = {}
    with policy(a.reader,a.wasm,mapper) as project:
        labels = []
        for i in range(0,n,256):
            labels.extend(project(rows[i:i+256]))
        for i in range(0,n,block):
            raw,names=rows[i:i+block],labels[i:i+block]
            source=source_journal(mapper,raw,names)
            for name,model in controls.items():
                tape,before,after=model.prepare(raw,names,source)
                if i in selected:
                    fixture=a.matched/f"block-{i}"
                    assert raw_block(fixture/"source.input")==raw
                    assert (fixture/"source.expected").read_bytes()==source
                    assert (fixture/f"{name}.input").read_bytes()==tape
                    statement=b"BRSTEP01"+mapper+model.code+before.encode()+after.encode()
                    assert (fixture/f"{name}.expected").read_bytes()==statement
                    assert before.size==i and after.size==i+block and (i!=0 or before==GENESIS)
                    claims[i,name]=(b"\1"+tape,b"DIRWORK1"+source+statement)
    a.output.mkdir(parents=True,exist_ok=True)
    cases = [(0,"fused"),(starts[0],"fused"),(starts[0],"single"),(starts[1],"single"),(starts[1],"fused")]
    results=[]
    for i,name in cases:
        item,statement=claims[i,name]
        path=a.output/f"{i}-{name}.input"
        proof=a.output/f"{i}-{name}.receipt"
        journal=a.output/f"{i}-{name}.journal"
        path.write_bytes(item)
        started=perf_counter()
        stats=subprocess.run([a.host,"prove",a.image,path,proof,"succinct"],capture_output=True,text=True,check=True)
        elapsed=perf_counter()-started
        subprocess.run([a.host,"verify",image_id,proof,journal],capture_output=True,check=True)
        assert journal.read_bytes()==statement
        result=dict(start=i,scheme=name,seconds=elapsed,receipt_bytes=proof.stat().st_size,
                    witness_bytes=len(item)-1,transition=stats.stdout.strip(),journal=sha256(statement).hexdigest())
        results.append(result)
        print(json.dumps(result),flush=True)
        (a.output/"proofs.json").write_text(json.dumps(dict(image=image_id,corpus=expected["corpus"],
            mapper=mapper.hex(),records_replayed=n,block=block,results=results),indent=2)+"\n")
    return results


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for key in ("verifier","corpus","reader","wasm","host","image","image_id","matched","output"):
        p.add_argument(key,type=Path)
    check(p.parse_args())
