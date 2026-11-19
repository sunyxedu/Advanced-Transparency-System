"""Measure a fresh resolved proof with Linux process-tree PSS and verify its expected journal separately."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import os
import subprocess
from time import perf_counter

from ct_semantic_index import verified_journal


def children(pid):
    result=set()
    try:
        threads=list(Path(f"/proc/{pid}/task").iterdir())
    except FileNotFoundError:
        return result
    for task in threads:
        try:
            result.update(map(int,(task/"children").read_text().split()))
        except (FileNotFoundError,ProcessLookupError):
            continue
    return result


def footprint(pid):
    todo=[pid]
    seen=set()
    pss=private=0
    while todo:
        current=todo.pop()
        if current in seen:
            continue
        seen.add(current)
        todo.extend(children(current))
        try:
            rows=Path(f"/proc/{current}/smaps_rollup").read_text().splitlines()
        except (FileNotFoundError,ProcessLookupError):
            continue
        for row in rows:
            parts=row.split()
            if parts[0]=="Pss:":
                pss+=int(parts[1])
            elif parts[0] in ("Private_Clean:","Private_Dirty:","Private_Hugetlb:"):
                private+=int(parts[1])
    return pss,private


def measure(a):
    assert os.environ.get("RISC0_DEV_MODE")=="0" and a.sample_ms>=100
    a.output.mkdir(parents=True,exist_ok=True)
    expected=a.journal.read_bytes()
    receipt=a.output/"measured.receipt"
    high_water=a.output/"maxrss-kib.txt"
    call=["/usr/bin/time","-f","%M","-o",high_water,a.host,"prove",a.program,a.input,receipt,"succinct",*a.sources]
    pss=private=samples=0
    start=perf_counter()
    with (a.output/"guest.log").open("w") as log:
        with subprocess.Popen(call,stdout=log,stderr=log) as process:
            while process.poll() is None:
                p,q=footprint(process.pid)
                pss=max(pss,p)
                private=max(private,q)
                samples+=1
                try:
                    process.wait(timeout=a.sample_ms/1000)
                except subprocess.TimeoutExpired:
                    continue
            assert process.returncode==0,(a.output/"guest.log").read_text()[-1400:]
    wall=perf_counter()-start
    assert pss>0 and verified_journal(a.host,a.image,receipt)==expected
    info=dict(image=a.image,witness=sha256(a.input.read_bytes()).hexdigest(),journal=sha256(expected).hexdigest(),
              sources=[sha256(p.read_bytes()).hexdigest() for p in a.sources],receipt_bytes=receipt.stat().st_size,
              cpus=sorted(os.sched_getaffinity(0)),rayon=os.environ.get("RAYON_NUM_THREADS"),seconds=wall,
              time_reported_maxrss_kib=int(high_water.read_text()),sampled_tree_pss_kib=pss,sampled_tree_private_kib=private,
              samples=samples,requested_sample_ms=a.sample_ms)
    (a.output/"memory.json").write_text(json.dumps(info,indent=2)+"\n")
    print(json.dumps(info),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("host","program","input","journal","output"):
        p.add_argument(field,type=Path)
    p.add_argument("sources",type=Path,nargs="*")
    p.add_argument("--image",required=True)
    p.add_argument("--sample-ms",type=int,default=500)
    measure(p.parse_args())
