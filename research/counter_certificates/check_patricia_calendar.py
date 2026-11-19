"""Check every marginal cutoff against the expanded tree and compare exact calendars on public records."""

import argparse
from base64 import b64decode
from collections import Counter
import gc
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from time import perf_counter
import tracemalloc

from check_ct_certified_service import policy
from ct_balance_log import route
from deadline_publication import predecessor_floors
from patricia_calendar import BirthDepth, Calendar, GapMinimum, PackedDepth
from trace_publication import PatriciaEvents, solve


def small():
    rng=Random(3771)
    minima=marginals=plans=depths=0
    for n in (1,2,3,12,33,86,257):
        values=[(rng.randrange(12),i) for i in range(n)]
        rmq=GapMinimum(values)
        for lo in range(n):
            for hi in range(lo+1,n+1):
                assert rmq.between(lo,hi)==min(values[lo:hi])
                minima+=1
    for n in range(1,24):
        for _ in range(10):
            records=[[rng.randrange(23) for _ in range(rng.randrange(5))] for _ in range(n)]
            index=PatriciaEvents(records,6)
            weights=[rng.randrange(12) for _ in index.parent]
            cal=Calendar(index,weights)
            packed,ordered=PackedDepth(index,weights),BirthDepth(index,weights)
            for v in range(len(weights)):
                path=[]
                ancestor=v
                while ancestor is not None:
                    path.append(ancestor)
                    ancestor=index.parent[ancestor]
                for t in range(n+1):
                    assert packed.query(v,t)==ordered.query(v,t)==sum(weights[j] for j in path if index.birth[j]<t)
                    depths+=1
            start=rng.randrange(n)
            expanded=[set(index.at(i,records[i])) for i in range(start,n)]
            for gap in (1,3,7,n):
                releases=list(range(n-start))
                deadlines=[t+rng.randrange(1,9) for t in releases]
                bounds=[max(f,i-gap+1) for i,f in enumerate(predecessor_floors(releases,deadlines))]
                rows=cal.changes(records,start,n,gap,floors=bounds)
                for i,terms in enumerate(rows):
                    for s in range(bounds[i],i+1):
                        seen=set().union(*expanded[s:i])
                        truth=sum(weights[v] for v in expanded[i]-seen)
                        assert sum(w for j,w in terms if j<=s)==truth
                        marginals+=1
                baseline=solve(expanded,weights,gap,start=start,per_cut=7,raw=1,floors=bounds)
                assert baseline==cal.solve(records,start,n,gap,floors=bounds,per_cut=7)
                plans+=1
    families=[]
    for h in (3,5,8):
        size=1 << h
        sequence=[(int(f"{i:0{h}b}"[::-1],2),) for i in range(size)]*3
        tree=PatriciaEvents(sequence,h)
        c=Calendar(tree,[1]*len(tree.parent))
        costs=list(c.changes(sequence,size,3*size,size))
        # In the second live cycle all h proper prefix lengths occur; the exact previous key is outside this gap.
        assert all(len(row)==h+1 for row in costs[size:])
        warm=[(1 << j,) for j in range(size)]+[(0,)]
        repeated=warm+[(0,)]*128
        chain=PatriciaEvents(repeated,size+1)
        cc=Calendar(chain,[1]*len(chain.parent))
        stats=Counter()
        plan=cc.solve(repeated,len(warm),len(repeated),16,stats=stats)
        slow=[chain.at(i,repeated[i]) for i in range(len(warm),len(repeated))]
        assert plan==solve(slow,[1]*len(chain.parent),16,start=len(warm),raw=1)
        families.append((size,h+1,sum(map(len,slow)),stats["suffix_adds"]))
    large=2048
    records=[(1 << j,) for j in range(large)]+[(0,)]
    index=PatriciaEvents(records,large)
    p=PackedDepth(index,[1]*len(index.parent))
    assert p.query(index.leaves[0],large+1)==large+1
    assert max(m.bit_length() for m in p.masks)<=large
    print(dict(range_minima=minima,marginal_cutoffs=marginals,identical_optima=plans,
               historical_depths=depths,skew_depth=large,structured=families))


def public(a):
    data=a.corpus.read_bytes()
    verify=[sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(verify,input=data,check=True,capture_output=True)
    raw=[b64decode(r,validate=True) for r in json.loads(data)["Texts"]]
    mapper=sha256(a.wasm.read_bytes()).digest()
    records=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,len(raw),256):
            records.extend(tuple(sorted({route(k) for k in row})) for row in project(raw[i:i+256]))
    n=len(records)
    assert 0<=a.start<n
    index=PatriciaEvents(records)
    weights=[1]*len(index.parent)
    memory={}
    if a.measure_memory:
        samples=[(j,index.birth[j]+1) for j in range(0,len(weights),max(1,len(weights)//179))]
        summary=None
        for backend in (PackedDepth,BirthDepth):
            gc.collect()
            tracemalloc.start()
            state=backend(index,weights)
            live,peak=tracemalloc.get_traced_memory()
            tracemalloc.stop()
            values=[state.query(v,t) for v,t in samples]
            assert summary is None or values==summary
            summary=values
            memory[backend.__name__]=dict(live=live,peak=peak,checked=len(samples))
            del state
    at=perf_counter()
    expanded=[index.at(i,records[i]) for i in range(a.start,n)]
    expanded_s=perf_counter()-at
    at=perf_counter()
    partition=Calendar(index,weights)
    partition_s=perf_counter()-at
    probes=[("rows",16,None)]
    if a.ct:
        stamps=[int.from_bytes(r[2:10],"big") for r in raw]
        peak=max(stamps[:a.start],default=0)
        releases=[]
        for t in stamps[a.start:]:
            peak=max(peak,t)
            releases.append((peak+59999)//60000)
        due=[(t+300000)//60000 for t in stamps[a.start:]]
        bounds=tuple(predecessor_floors(releases,due))
        probes.append(("300-second clock",max(i-f for i,f in enumerate(bounds,1)),bounds))
    out=[]
    for name,gap,bounds in probes:
        stats=Counter()
        at=perf_counter()
        p=solve(expanded,weights,gap,start=a.start,per_cut=0,raw=1,floors=bounds)
        direct_s=perf_counter()-at
        at=perf_counter()
        compact=partition.solve(records,a.start,n,gap,floors=bounds,stats=stats)
        compact_s=perf_counter()-at
        assert compact==p
        out.append(dict(profile=name,gap=gap,minimum=p.price,cuts=p.cuts,expanded_solve_s=direct_s,
                        compact_solve_s=compact_s,**stats))
    info=dict(corpus=sha256(data).hexdigest(),start=a.start,end=n,keys=len(index.leaves),
              normalized=sum(len(r) for r in records[a.start:]),expanded_events=sum(map(len,expanded)),
              expanded_setup_s=expanded_s,compact_setup_s=partition_s,depth_index_bytes=memory,cases=out)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(info,separators=(",",":"))+"\n")
    print([(v["profile"],v["minimum"],v["suffix_adds"],len(v["cuts"])) for v in out])


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","output"):
        p.add_argument(field,type=Path,nargs="?")
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--start",type=int,default=0)
    p.add_argument("--measure-memory",action="store_true")
    args=p.parse_args()
    if args.corpus:
        public(args)
    else:
        small()
