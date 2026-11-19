"""Compare two pinned RISC-V directory transitions with the same explicitly exposed source statement."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import re
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory

import cbor2
from check_ct_certified_service import policy
from check_public_directory_work import wire
import checkpoint_manifest as cm
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency


def checked(a):
    corpus = a.corpus.read_bytes()
    verifier = ([sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"])
    subprocess.run(verifier,input=corpus,check=True,capture_output=True)
    data = json.loads(corpus)
    if a.prior:
        previous = a.prior.read_bytes()
        subprocess.run(verifier,input=previous,check=True,capture_output=True)
        assert json.loads(previous)["Texts"] == data["Texts"][:a.start]
    raw = [b64decode(s,validate=True) for s in data["Texts"]]
    end = a.stop or len(raw)
    assert 0 <= a.start < end <= len(raw) and a.start%16 == end%16 == 0
    starts=list(range(0,end,16))
    calendar=None
    if a.calendar is not None:
        cal=json.loads(a.calendar.read_bytes())
        assert cal["corpus"]==sha256(corpus).hexdigest() and cal["start"]==a.start and cal["end"]==end and cal["gap"]==16
        selected=[p for p in cal["plans"] if p["kind"]==a.objective and p["per_publication"]==a.per_publication]
        assert len(selected)==1
        cuts=[a.start+t for t in selected[0]["cuts"]]
        assert cuts[-1]==end and all(0<b-i<=16 for i,b in zip([a.start]+cuts,cuts))
        starts=list(range(0,a.start,16))+[a.start]+cuts[:-1]
        calendar=dict(kind=a.objective,per_publication=a.per_publication,minimum=selected[0]["minimum"])
    intervals=list(zip(starts,starts[1:]+[end],strict=True))
    ids = json.loads((a.images/"images.json").read_bytes())
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex() == ids["policy"]
    a.output.mkdir(parents=True,exist_ok=True)
    names = {1:"endpoint",2:"joint",3:"batch-cut",4:"compact-joint",5:"bucket-buffered",6:"bucket-binary"}
    tree, pos = Directory(TreeHash,True), {}
    for record in raw:
        tree.append_leaf(TreeHash.leaf(record))
    models = {m:service.Archive(m,mapper,Random(0x4e504c47),raw_view=(tree,raw)) for m in a.modes}
    labels = []
    with policy(a.reader,a.wasm,mapper) as project:
        for at in range(0,end,256):
            labels.extend(project(raw[at:min(at+256,end)]))
    for i, keys in enumerate(labels):
        for key in set(keys):
            pos.setdefault(key,[]).append(i)
    def execute(mode, at, count, witness, source, statement):
        with TemporaryDirectory() as folder:
            input_path = Path(folder)/"input"
            journal = Path(folder)/"journal"
            input_path.write_bytes(witness)
            r = subprocess.run([a.host,"execute",a.images/"checkpoint_work.bin",input_path,journal],
                               capture_output=True,text=True)
            if r.returncode:
                raise RuntimeError(f"directory VM failed for {mode} at {at}: {r.stderr[-1500:]}")
            assert journal.read_bytes() == b"CPWORK01"+source+statement
        cycles = int(re.search(r"user_cycles=(\d+)",r.stdout)[1])
        return dict(mode=names[mode],start=at,rows=count,cycles=cycles,witness_bytes=len(witness))
    measured, todo = [], deque()
    fixtures = {0,a.start,starts[-1]}
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        for at,stop in intervals:
            block, tags = raw[at:stop], labels[at:stop]
            m, payloads = cm.make(mapper,at,block,tags)
            source = m.statement()
            if at in fixtures:
                target = a.output/f"block-{at}"
                target.mkdir(exist_ok=True)
                (target/"source.input").write_bytes(cm.raw_input(at,block))
                (target/"source.expected").write_bytes(source)
            for mode, model in models.items():
                tape, expected = model.ingest(m,payloads,source)
                assert model.state.raw == tree.at(stop).root
                if at in fixtures:
                    (target/f"{names[mode]}.input").write_bytes(tape)
                    (target/f"{names[mode]}.expected").write_bytes(expected)
                if at >= a.start or a.verify_warmup:
                    todo.append(pool.submit(execute,mode,at,stop-at,tape,source,expected))
                if len(todo) >= 3*a.workers:
                    result = todo.popleft().result()
                    if result["start"] >= a.start:
                        measured.append(result)
            for left, right in ((1,3),(2,4)):
                if left in models and right in models:
                    assert models[left].state == models[right].state
        for job in todo:
            result = job.result()
            if result["start"] >= a.start:
                measured.append(result)
    past = sorted(k for k, where in pos.items() if where[0] < max(1,a.start))
    if not past:
        past = sorted(pos)
    missing = b"checkpoint-work.absent."
    assert missing not in pos
    keys = {missing,max(past,key=lambda k:bisect_left(pos[k],a.start)),*past[::max(1,len(past)//9)]}
    reads = []
    for n in sorted({0,max(0,a.start-1),a.start,min(end,a.start+1),(a.start+end)//2,end-1,end}):
        pin = tree.at(n).root
        verify_consistency(n,len(raw),pin,tree.root(),consistency_path(tree.at(len(raw)),n))
        for key in sorted(keys):
            positions = pos.get(key,[])
            for lo in {0,n//2,n}:
                rows = positions[bisect_left(positions,lo):bisect_left(positions,n)]
                for latest in (False,True):
                    target = tuple((i,raw[i]) for i in (rows[-1:] if latest else rows))
                    for mode, model in models.items():
                        e = model.evidence(n,key,lo,n,latest)
                        assert service.read(model.p,mode,model.state,n,pin,key,lo,n,latest,e) == target
                        reads.append(dict(mode=names[mode],pin=n,low=lo,returned=len(target),latest=latest,
                                          bytes=len(cbor2.dumps(wire(e),canonical=True))))
    total = {}
    for mode in models:
        name = names[mode]
        cases = [r for r in measured if r["mode"] == name]
        empties = [r["bytes"] for r in reads if r["mode"] == name and r["low"] < r["pin"] and not r["returned"]]
        total[name] = dict(cycles=sum(r["cycles"] for r in cases),witness_bytes=sum(r["witness_bytes"] for r in cases),
                           median_cycles=median(r["cycles"] for r in cases),max_cycles=max(r["cycles"] for r in cases),
                           empty_bytes=median(empties) if empties else None)
    result = dict(corpus=sha256(corpus).hexdigest(),mapper=mapper.hex(),source_image=ids["source"],work_image=ids["work"],
                  policy="authenticated operator history with independent raw replay; CPWORK01 exposes the source assumption",
                  raw_records=len(raw),native_through=end,from_raw=a.start,to_raw=end,block=16 if calendar is None else None,
                  max_gap=16,calendar=calendar,profile=dict(bits=2,capacity=4,tags=40),
                  warmup_executed=a.verify_warmup,raw_root=tree.root().hex(),total=total,cases=measured,queries=reads)
    (a.output/"work.json").write_text(json.dumps(result,separators=(",",":"))+"\n")
    print(json.dumps(dict(total=total,reads=len(reads))),flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for key in ("verifier","corpus","reader","wasm","host","images","output"):
        p.add_argument(key,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--prior",type=Path)
    p.add_argument("--start",required=True,type=int)
    p.add_argument("--stop",type=int)
    p.add_argument("--workers",type=int,default=3)
    p.add_argument("--verify-warmup",action="store_true")
    p.add_argument("--modes",nargs="+",type=int,choices=range(1,7),default=(1,2))
    p.add_argument("--calendar",type=Path)
    p.add_argument("--objective",choices=("patricia-nodes","source-keys"),default="patricia-nodes")
    p.add_argument("--per-publication",type=int,default=0)
    checked(p.parse_args())
