"""Execute the actual empty-at-boundary suffix index for every busy epoch in a measured primary trace."""

import argparse
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
import checkpoint_manifest as cm
from checkpoint_overlay import Schedule
import checkpoint_service as svc
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


def check(a):
    data=a.corpus.read_bytes()
    cmd=[sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(cmd,input=data,check=True,capture_output=True)
    trace=json.loads((a.work/"work.json").read_bytes())
    assert trace["corpus"]==sha256(data).hexdigest() and trace["block"]==16
    start,end=trace["from_raw"],trace["to_raw"]
    raw=[b64decode(v,validate=True) for v in json.loads(data)["Texts"]]
    tree=Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    mapper=sha256(a.wasm.read_bytes()).digest()
    ids=json.loads((a.images/"images.json").read_bytes())
    assert ids["work"]==trace["work_image"] and mapper.hex()==trace["mapper"]
    with policy(a.reader,a.wasm,mapper) as project:
        labels=[]
        for i in range(start,end,256):
            labels.extend(project(raw[i:min(i+256,end)]))
    main={r["start"]:r["cycles"] for r in trace["cases"] if r["mode"]=="bucket-buffered"}
    blocks={}
    for i in range(start,end,16):
        m,nodes=cm.make(mapper,i,raw[i:i+16],labels[i-start:i-start+16])
        blocks[i]=(m,nodes,m.statement())
    def execute(record):
        tape,expected,source=record
        with TemporaryDirectory() as folder:
            path=Path(folder)/"input";path.write_bytes(tape)
            journal=Path(folder)/"out"
            result=subprocess.run([a.host,"execute",a.images/"checkpoint_work.bin",path,journal],
                                  capture_output=True,text=True,check=True)
            assert journal.read_bytes()==b"CPWORK01"+source+expected
        return int(re.search(r"user_cycles=(\d+)",result.stdout)[1])
    tasks,plans={},{}
    for quantum in (1 << 18,1 << 19,1 << 20):
        schedule=Schedule()
        suffix=None
        entries=[]
        reads=0
        for i in range(start,end,16):
            prior=schedule.spent
            busy=schedule.tick(main[i],quantum,16)
            tag=None
            if busy:
                base=start+schedule.base
                if suffix is None:
                    suffix=svc.Archive(a.side_mode,mapper,raw_view=(tree,raw),start=base)
                assert suffix.start==base and suffix.state.size==i
                m,nodes,source=blocks[i]
                tape,journal=suffix.ingest(m,nodes,source)
                tag=(base,i)
                if tag in tasks:
                    assert tasks[tag]==(tape,journal,source)
                else:
                    tasks[tag]=(tape,journal,source)
                for pin in (i+1,i+16):
                    for k in {b"busy-epoch.missing.",*labels[i-start]}:
                        for latest in (False,True):
                            e=suffix.evidence(pin,k,base,pin,latest)
                            expected=tuple((j,raw[j]) for j in range(base,pin) if k in labels[j-start])
                            assert svc.read(suffix.p,a.side_mode,suffix.state,pin,tree.at(pin).root,k,base,pin,latest,e)==(
                                expected[-1:] if latest else expected)
                            reads+=1
            else:
                suffix=None
            entries.append((schedule.spent-prior,tag))
        plans[quantum]=(entries,schedule,reads)
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        actual=dict(zip(tasks,pool.map(execute,tasks.values()),strict=True))
    results={}
    for q,(events,s,reads) in plans.items():
        secondary=[actual[tag] if tag is not None else 0 for _,tag in events]
        add=sum(secondary)
        peak_side=max(secondary,default=0)
        assert add*q <= peak_side*s.busy_budget <= peak_side*s.work
        results[q]=dict(busy_epochs=s.epochs,busy_steps=sum(tag is not None for _,tag in events),
                        original_rows_in_longest_suffix=s.longest_suffix,primary_work=s.work,
                        primary_unfinished_at_stop=s.debt,extra_verified_suffix_cycles=add,
                        peak_suffix_cycles=peak_side,maximum_modeled_tick=max(w+c for (w,_),c in zip(events,secondary)),
                        suffix_reads=reads)
    report=dict(corpus=trace["corpus"],main="bucket-buffered",suffix_mode=a.side_mode,start=start,end=end,
                assumptions="primary guest-cycle work treated as preemptible; suffix guest actually executed, source disclosed",
                distinct_suffix_steps=len(tasks),results=results)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(results),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","images","work","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--workers",type=int,default=2)
    p.add_argument("--side-mode",type=int,choices=(4,6),default=6)
    check(p.parse_args())
