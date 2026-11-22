"""Verify a single repair multicast for readers at different independently pinned native Go and Sabre releases."""

from hashlib import sha256
from itertools import combinations
from pathlib import Path
from random import Random
import json
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_pascal_service import union_intervals,encode_bundle,extract,origin_pool,JointOrigin
from pascal_source_sheets import Blobs
from prefix_moment_archive import ROOT
from public_repair_service import original_replay,sheet_wire,wire
from universal_row_repair import symbols
from shared_window_service import release


def math():
    tested=0
    for n in range(1,9):
        rng=Random(177+n)
        for _ in range(250):
            needs=[(t,rng.randint(0,t)) for t in range(1,n+1) if rng.randrange(3)]
            union=sum((1<<b)-(1<<a) for a,b in union_intervals(needs))
            for wrong in range(1,1<<n):
                if wrong&~union:continue
                assert any(0<(wrong% (1<<t)).bit_count()<=r for t,r in needs);tested+=1
    return tested


def run(case,end):
    s=obtain(case,end);src=Blobs(s.raw);dates=[v.size for v in s.views['ordinary'][1:]]
    rng=Random(419);plan=[];locals=[];sizes=[]
    for j,n in enumerate(dates):
        lost=min(n//2,8 if j<2 else 24)
        ids=rng.sample(range(n),lost+1);erased=ids[:lost];wrong=ids[-1]
        guess=list(s.raw[:n])
        for i in erased:guess[i]=b''
        guess[wrong]=s.raw[(wrong+1)%n]
        t=sum(len(symbols(s.raw[i])) for i in ids)
        plan.append([n,src.offsets[n],5,lost+2,t]);locals.append((erased,wrong,guess))
    bundle=encode_bundle(src,plan);signed=origin_pool(s,dates)
    public=wire([b'HQmult01',dates,bundle,signed])
    root=ROOT/(case+str(end));(root/'multi-head.public').write_bytes(public)
    family=JointOrigin(s.trust.origin,dates,*signed,s.notes);checks=[]
    for j,(erased,wrong,guess) in enumerate(locals):
        n,z,sheet=extract(bundle,j);assert n==dates[j]
        assert sheet_wire(n,sheet)==sheet_wire(n,src.sheet(n,location=plan[j][3],lanes=5,payload=plan[j][4]))
        question=[r for r in s.requests['ordinary'] if r[0]<=j+1]
        for kind in ('ordinary','grouped'):
            q=question if kind=='ordinary' else [[*r[:-1],release(kind,s.views[kind][r[0]])[2]] for r in question]
            gold=wanted(s,q)
            ans,stats=original_replay(kind,s.trust,family.at(n),dates[:j+1],q,guess,set(erased),1,sheet_wire(n,sheet),s.reader,s.wasm,s.notes)
            assert list(ans)==list(gold) and stats['suspect']==sorted([*erased,wrong])
            checks.append(dict(role=kind,end=n,questions=len(q),outputs=sum(map(len,ans)),erasures=len(erased),
                               answer=sha256(caps.encode([sha256(caps.encode(v)).digest() for v in ans])).hexdigest()))
    needed=[sum(min(n,r)*lanes+min(z,m) for n,z,lanes,r,m in plan),sum(len(x)//8 for x in bundle[-1])]
    return dict(queries=checks,plan=plan,unshared_field_words=needed[0],union_field_words=needed[1],
                packet_bytes=len(public),native_proof_words=len(signed[1])//32,common_sha256=sha256(public).hexdigest())


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('math','go','sabre'))
    a=p.parse_args();result=dict(confusable_supports=math()) if a.case=='math' else run(a.case,144 if a.case=='go' else 464)
    (ROOT/('multi-'+a.case+'.json')).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result.get('union_field_words',result.get('confusable_supports')))
