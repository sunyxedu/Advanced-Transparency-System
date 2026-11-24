"""Check primitive cold-transfer bounds, complete historical routes and the cost of all on-disk indexes."""

from collections import Counter
from itertools import product
from pathlib import Path
from random import Random
import json
import os

from check_birth_routing import AREA,original
from cold_birth_routing import ColdBits,ColdRouter,O,P,R,Z,compile_wire,encode_vector
from succinct_birth_routing import encode
from vindex_dated_plan import NativePlan
from vindex_external_audit import bit


class Meter:
    def __init__(self,source,page):self.source=source;self.page=page;self.reset()
    def reset(self):self.pages=set();self.calls=0;self.bytes=0;self.max_bytes=0
    def read(self,a,n):
        assert a>=0 and n>=0;self.calls+=1;self.bytes+=n;self.max_bytes=max(n,self.max_bytes)
        if n:self.pages.update(range(a//self.page,(a+n-1)//self.page+1))
        if isinstance(self.source,int):return os.pread(self.source,n,a)
        return self.source[a:a+n]


def rejected(fn):
    try:fn()
    except ValueError:return
    raise ValueError('invalid cold navigation was accepted')


def vector(seq,w,flags):
    raw=encode_vector(seq,flags,w);meter=Meter(raw,w*w//8);bits=ColdBits(meter.read,w,0,len(raw));return bits,meter,raw


def primitive():
    counted=Counter();rng=Random(76353)
    for w in (8,16,32,64):
        options=[[],[0]*95,[1]*66,[int(i%(2*w)==2) for i in range(2*w*w+1)],
                 [int(i%(2*w)!=2) for i in range(2*w*w+1)],
                 [rng.randrange(2) for _ in range(6*w*w+3)]]
        for seq in options:
            v,m,_=vector(seq,w,R|O|Z);ones=0
            for i,k in enumerate(seq):
                j=ones if k else i-ones;m.reset();assert v.select(k,j)==i and m.calls==2
                assert len(m.pages)<=5 and m.max_bytes<=max(2*v.width,w*w//8+1)
                m.reset();assert v.at(i)==k and v.rank(i)==ones and len(m.pages)<=6;ones+=k
                counted['rank_select_positions']+=1
            assert v.rank(len(seq))==sum(seq)
            for k in (0,1):rejected(lambda:v.select(k,-1));rejected(lambda:v.select(k,ones if k else len(seq)-ones))
    words=[]
    def dyck(p,stack,opened,prefix):
        if len(prefix)==2*p:words.append(prefix);return
        if opened<p:dyck(p,stack+1,opened+1,[*prefix,1])
        if stack:dyck(p,stack-1,opened,[*prefix,0])
    for p in range(1,8):dyck(p,0,0,[])
    for w in (8,16,32,64):
        # In the last family the first w openings match many distinct far
        # destination blocks. A single destination per source is incorrect.
        seqs=[*words,[1]*(8*w)+[0]*(8*w),[1,0]*(8*w),[1]*w+([0]+[1,0]*w)*w]
        for seq in seqs:
            v,m,raw=vector(seq,w,R|O|P);pairs=[];pending=[]
            for j,x in enumerate(seq):
                if x:pending.append(j)
                else:pairs.append((pending.pop(),j))
            assert not pending;counted['pioneers']+=v.pioneers
            for a,b in pairs:
                m.reset();assert v.match(a)==b and m.calls<=8 and len(m.pages)<=16
                assert m.max_bytes<=v.width+w//8
                counted['parentheses']+=1;counted['far']+=(a//w!=b//w)
            far=next(((a,b) for a,b in pairs if a//w!=b//w),None)
            if far:
                damaged=bytearray(raw);damaged[v.target:v.target+v.width*v.pioneers]=bytes(v.width*v.pioneers)
                changed=ColdBits(lambda a,n:damaged[a:a+n],w,0,len(damaged));rejected(lambda:changed.match(far[0]));counted['rejected_false_pioneer_files']+=1
    return dict(counted)


def tiny():
    cases=0
    for D,E in ((3,3),(4,2)):
        values=[[x for x in range(D) if i>>x&1] for i in range(1<<D)]
        for dates in product(values,repeat=E):
            src=original(dates);wire,change=encode(src);cold=ColdRouter.from_wire(compile_wire(wire))
            for e,i in enumerate(src.root_ids):assert cold.root(e)==(change[i-1] if i else None)
            for i,(l,r) in enumerate(src.pairs):assert cold.children(change[i])==(change[l],change[r])
            cases+=1
    return cases


def real(name,src):
    plan=NativePlan(src);raw,change=encode(plan);assert raw==(AREA/(name+'.birth-routing')).read_bytes()
    receipt=compile_wire(raw);path=AREA/(name+'.birth-cold');path.write_bytes(receipt)
    f=os.open(path,os.O_RDONLY)
    try:
        m=Meter(f,4096);reader=ColdRouter(m.read);header=dict(reads=m.calls,bytes=m.bytes,pages=len(m.pages))
        # Bound all roots and a reproducible sample of physical forks. The
        # companion checker verifies every fork of the raw transcript.
        for e,old in enumerate(plan.root_ids):assert reader.root(e)==(change[old-1] if old else None)
        rng=Random(9162+len(change));sample=rng.sample(range(len(plan.pairs)),min(512,len(plan.pairs)))
        for i in sample:assert reader.children(change[i])==tuple(change[x] for x in plan.pairs[i])
        source=Path('tmp/extended-vindex-pages-2026-11-24/all-multi-responses.json') if name=='go262144' else src.parent/'upstream.jsonl'
        views=json.loads(source.read_bytes()) if name=='go262144' else [json.loads(row) for row in source.read_text().splitlines()]
        q=[]
        for epoch,row in enumerate(views,1 if name=='go262144' else 0):
            keys=sorted(row['Windows']) if name=='go262144' else [x['Key'] for x in row['Queries']]
            q.extend((epoch,k.encode()) for k in keys)
        traces=[]
        for epoch,key in rng.sample(q,min(64,len(q))):
            old=plan.root_ids[epoch]-1;m.reset();actual=reader.root(epoch);assert actual==(change[old] if old>=0 else None);depth=0
            while 0<=old<plan.branch_rows:
                base=plan.site_of[old];children=reader.children(actual);assert children==tuple(change[v] for v in plan.pairs[old]);side=bit(key,plan.splits[base]);actual=children[side];old=plan.pairs[old][side];depth+=1
            traces.append([depth,m.calls,len(m.pages),m.bytes,m.max_bytes])
        maxima=list(map(max,zip(*traces)));averages=[sum(v)/len(v) for v in zip(*traces)]
        return dict(raw_wire=len(raw),complete_support_wire=len(receipt),word=reader.word,root_catalogues=len(plan.root_ids),sampled_forks=len(sample),
                    cold_metadata_header=header,queries=len(traces),navigation_fields='old depth, actual pread calls, distinct 4KiB pages, requested bytes, largest one read',
                    averages=averages,maxima=maxima,structural_pioneers={k:reader.v[k].pioneers for k in ('forest','dfuds')},
                    interpretation='Navigation only. Original native split decisions and starting authority are externally fixed. The complete byte count includes all rank/select, BP and DFUDS support.')
    finally:os.close(f)


if __name__=='__main__':
    stats=dict(primitives=primitive(),tiny=tiny(),real={});print(stats['primitives'],stats['tiny'],flush=True)
    for name in ('sabre8192','go49152','argon24576','go262144'):
        p=Path('tmp/vindex-stateless-map-2026-11-24/native') if name=='go262144' else Path('tmp/trillian-external-audit-2026-11-23')/name/'dated';row=real(name,p);stats['real'][name]=row
        print(name,row['complete_support_wire'],row['averages'],row['maxima'],flush=True)
    (AREA/'cold-birth-routing.json').write_text(json.dumps(stats,indent=2)+'\n')
