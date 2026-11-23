"""Check alternative class partitions against the unchanged Go scanner and price their actual row descriptors."""

from collections import Counter
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
from time import perf_counter

from byte_row_projection import encode_plan
from check_shared_native_histories import obtain
import external_prefix_caps as caps
from memchr_wasm_guard import ROOT as GUARD_HOME,evaluate,profile
from observation_byte_plan import plan
from public_repair_service import wire

OUT=Path('tmp/partial-raw-source-2026-11-23/byte-planner')
NEEDLES=(10,32,46,47)


def immediate(req):
    out=[]
    for v,entries in groupby(enumerate(req),lambda z:z[1]):
        ids=[i for i,_ in entries]
        if v is not None:out.append((ids[0],ids[-1]+1,v))
    return out


def one_mask(raw,req,choices):
    best=[];cost=len(raw)
    for t in choices:
        runs=immediate([t if m is not None and not m&~t and not (t>>c)&1 else None for c,m in zip(raw,req)])
        # Full run admission, then drop unprofitable short regions; byte pricing is checked independently.
        for minimum in (1,4):
            picked=[p for p in runs if p[1]-p[0]>=minimum]
            n=len(encode_plan(len(raw),picked))+len(raw)-sum(j-i for i,j,_ in picked)
            if n<cost:best,cost=picked,n
    return best


def record(raw,classes,needles=NEEDLES,*,single=True):
    table=[sum(1<<b for j,b in enumerate(needles) if flag>>j&1) for flag in range(1<<len(needles))]
    req=[None if f==128 else table[f] for f in classes]
    before=immediate(req);best=plan(raw,req)[0]
    choices=[[],before,best]
    if single:choices.append(one_mask(raw,req,table))
    def encode(p):
        mask=bytearray([128])*len(raw)
        for i,j,bits in p:
            value=sum(1<<k for k,b in enumerate(needles) if bits>>b&1)
            mask[i:j]=bytes([value])*(j-i)
        visible=bytes(v for v,m in zip(raw,mask,strict=True) if m==128)
        return encode_plan(len(raw),p),visible,bytes(mask)
    reps=[encode(p) for p in choices]
    winner=min(range(len(reps)),key=lambda k:len(reps[k][0])+len(reps[k][1]))
    return reps,choices[winner],reps[winner],winner


def run(n):
    data=obtain('go',n);binary=GUARD_HOME/'check'
    labels,classes,counters=profile(binary,data.raw,NEEDLES)
    assert labels==list(map(set,data.labels))
    packets=[[] for _ in range(4)];chosen=[];frames=[];modes=Counter();plans=[]
    start=perf_counter()
    for raw,m in zip(data.raw,classes,strict=True):
        reps,p,actual,mode=record(raw,m,single=n<=1024)
        for r,(desc,visible,_) in zip(packets,reps):r.append([desc,visible])
        desc,visible,mask=actual;chosen.append([desc,visible]);modes[mode]+=1;plans.append(p)
        # The checked intrinsic receives a representative outside the certified negative class.
        frames.append((bytes(v if k==128 else 65 for v,k in zip(raw,mask,strict=True)),mask))
    elapsed=perf_counter()-start
    assert evaluate(binary,frames,NEEDLES)==labels
    candidates=dict(literal=packets[0],original_grouping=packets[1],dp=packets[2],locally_chosen=chosen)
    if n<=1024:candidates['one_mask']=packets[3]
    def stats(rows):
        return dict(description=sum(len(d) for d,v in rows),clear_bytes=sum(len(v) for d,v in rows),
                    compressed_plaintext_and_shape=len(wire(rows)))
    report=dict(n=n,seconds=elapsed,needles=list(NEEDLES),chosen=dict(modes),plans={k:stats(d) for k,d in candidates.items()})
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/f'go{n}.cbor').write_bytes(caps.encode(plans))
    (OUT/f'go{n}.json').write_text(json.dumps(report,indent=2)+'\n')
    print(report,flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('n',type=int);a=p.parse_args();run(a.n)
