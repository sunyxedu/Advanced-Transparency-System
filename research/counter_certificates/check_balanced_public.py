"""Compare source-conditioned directory transitions and detached historical reads on signed original intervals."""

import argparse
from bisect import bisect_left
from collections import defaultdict,deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import re
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
import checkpoint_manifest as cm
import checkpoint_service as svc
import compact_checkpoint_query as cold
from rfc_interval_store import Records
from source_public_sample import load


def run(a):
    content=a.corpus.read_bytes()
    sample=load(content,a.verifier,a.ct_log if a.ct else None)
    start=sample.base if a.start is None else a.start
    stop=sample.end if a.stop is None else a.stop
    assert sample.base<=start<stop<=sample.end and (start-sample.base)%16==0
    mapper=sha256(a.wasm.read_bytes()).digest()
    ids=json.loads((a.images/"images.json").read_bytes())
    assert ids["policy"]==mapper.hex()
    labels=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(sample.base,stop,256):
            labels.extend(project(sample.slice(i,min(i+256,stop))))
    positions=defaultdict(list)
    for i,names in enumerate(labels,sample.base):
        for k in set(names):
            positions[k].append(i)
    original=Records(sample.base,sample.rows)
    models={m:svc.Archive(m,mapper,Random(0x4e504c47),raw_view=(sample.tree,original),start=sample.base) for m in a.modes}
    def execute(m,pos,n,tape,journal,public):
        with TemporaryDirectory() as tmp:
            source=Path(tmp)/"input"
            destination=Path(tmp)/"journal"
            source.write_bytes(tape)
            proc=subprocess.run([a.host,"execute",a.images/"checkpoint_work.bin",source,destination],capture_output=True,text=True)
            if proc.returncode:
                raise RuntimeError(f"mode {m} at {pos}: {proc.stderr[-1300:]}")
            assert destination.read_bytes()==b"CPWORK01"+public+journal
        return dict(mode=m,base=pos,count=n,bytes=len(tape),cycles=int(re.search(r"user_cycles=(\d+)",proc.stdout)[1]))
    cases=[]
    pending=deque()
    with ThreadPoolExecutor(max_workers=a.workers) as workers:
        for i in range(sample.base,stop,16):
            end=min(stop,i+16)
            m,rows=cm.make(mapper,i,sample.slice(i,end),labels[i-sample.base:end-sample.base])
            public=m.statement()
            for mode,model in models.items():
                tape,journal=model.ingest(m,rows,public)
                assert model.state.raw==sample.tree.at(end).root
                if i>=start or a.verify_warmup:
                    pending.append(workers.submit(execute,mode,i,end-i,tape,journal,public))
                if len(pending)>=3*a.workers:
                    result=pending.popleft().result()
                    if result["base"]>=start:
                        cases.append(result)
        for job in pending:
            result=job.result()
            if result["base"]>=start:
                cases.append(result)
    names=sorted(positions)
    absent=b"balanced-source-window.never-present."
    assert absent not in positions
    queries={absent,*names[::max(1,len(names)//7)]}
    if names:
        queries.add(max(names,key=lambda k:len(positions[k])))
    sizes=defaultdict(list)
    for pin in sorted({sample.base,start,start+1,(start+stop)//2,stop-1,stop}):
        for name in queries:
            matches=positions.get(name,[])
            for lo,hi in {(sample.base,pin),(sample.base+(pin-sample.base)//3,pin),(pin,pin)}:
                where=matches[bisect_left(matches,lo):bisect_left(matches,hi)]
                for latest in (False,True):
                    truth=tuple((j,original[j]) for j in (where[-1:] if latest else where))
                    for mode,model in models.items():
                        blob=cold.encode(model,pin,name,lo,hi,latest)
                        assert cold.read(model.p,mode,model.state,pin,sample.tree.at(pin).root,name,lo,hi,latest,blob)==truth
                        category="trivial" if hi==lo else "empty" if not truth else "latest" if latest else "complete"
                        sizes[mode,category].append(len(blob))
    report=dict(corpus=sha256(content).hexdigest(),sample_base=sample.base,start=start,stop=stop,guest=ids["work"],
                source_assumption="CPSRC001 disclosed by work image; original signatures and mapper independently checked",
                balanced_height=models[7].index.top.rank if 7 in models else None,cases=cases,
                totals={m:sum(v["cycles"] for v in cases if v["mode"]==m) for m in models},
                cold={m:{c:dict(cases=len(v),median=median(v)) for (mode,c),v in sizes.items() if mode==m} for m in models})
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(json.dumps({k:report[k] for k in ("start","stop","balanced_height","totals")}),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","images","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--start",type=int)
    p.add_argument("--stop",type=int)
    p.add_argument("--modes",type=int,nargs="+",choices=(4,5,6,7),default=(4,5,7))
    p.add_argument("--workers",type=int,default=2)
    p.add_argument("--verify-warmup",action="store_true")
    run(p.parse_args())
