"""Audit ranked gaps at every original epoch and test anonymous classes on independent nontrivial incidence systems."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import subprocess

from check_flat_sorted_source import env
from check_geometry_margin_source import inputs
from ct_cold_disclosure import TreeHash
import geometry_margin_source as geo
from margin_inference import Margins
import margin_source as mf
from margin_issued import IMAGE as JOINT
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path


def rejects(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('incorrect source projection accepted')


def check_index(ar):
    checks=0;full=sorted(ar.histories)
    for epoch,f in enumerate(ar.frames):
        cuts=[k for k in full if ar.histories[k][0][0]<=epoch]
        extras=[b'\0'*32,b'\xff'*32]+[(int.from_bytes(k,'big')^1).to_bytes(32,'big') for k in cuts]
        for batch in ([*cuts,*extras],[],*([k] for k in full[::max(1,len(full)//8)])):
            wire=geo.key_proof(ar,epoch,batch);got=geo.read_keys(f,batch,wire)
            truth={k:tuple(x for x in ar.histories.get(k,()) if x[0]<=epoch) for k in batch}
            require(got==truth,'genuine historic present/absent geometry mismatch');checks+=len(batch)
            if wire:
                bad=wire[:-1]+bytes([wire[-1]^1]);rejects(lambda:geo.read_keys(f,batch,bad))
        runs,types=ar.residuals[epoch]
        geo.read_residual(f,runs,types)
        if f.width:
            if runs or types:rejects(lambda:geo.read_residual(f,(),()))
            else:rejects(lambda:geo.read_residual(f,((0,1,1),),((0,2,1,1),)))
    return checks


def synthetic():
    rng=Random(7654);records=[];base=0;count=0
    for epoch in range(1,42):
        n=rng.randrange(15,40);rowsets={}
        for i in range(rng.randrange(3,12)):
            rowsets[i.to_bytes(32,'big')]=sorted(rng.sample(range(n),rng.randrange(1,n)))
        if epoch==1:rowsets={i.to_bytes(32,'big'):[0,2+i,8] for i in range(3)};n=10
        rows=[(k,base+v[0],base+v[-1],len(v)) for k,v in rowsets.items()];fan=[sum(j in p for p in rowsets.values()) for j in range(n)]
        runs,types=geo.residual(base,rows,fan);frame=geo.Frame(epoch,base,n,b'\0'*32,0,geo.EMPTY,*geo.residual_hashes(n,runs,types))
        checked=Margins(fan,{k:(f-base,l-base,r) for k,f,l,r in rows})
        require(geo.columns(frame,runs)==checked.cols and dict(Counter(checked.unknown.values()))==
                {(a,b,r):m for a,b,r,m in types},'independent residual classification differs')
        selected={k:((epoch,f,l,r),) for k,f,l,r in rows[::2]}
        fixed,named,remain=geo.partition_named(frame,runs,types,selected)
        require(named=={k:w for k,w in checked.unknown.items() if k in selected} and
                remain==dict(Counter(t for k,t in checked.unknown.items() if k not in selected)) and
                fixed=={k:w for k,w in checked.fixed.items() if k in selected},'residual named/anonymous split changed')
        renamed=[((int.from_bytes(k,'big')+19).to_bytes(32,'big'),f,l,r) for k,f,l,r in rows]
        require(geo.residual(base,renamed,fan)==(runs,types),'anonymous residual encodes route identity')
        records.append((base,rows,fan,sha256(pack('>I',epoch)).digest()));base+=n;count+=len(types)
    return records,count


def run():
    records,count=synthetic();ar=geo.Archive(records);checks=check_index(ar);rows=[]
    m=Directory(TreeHash,True)
    for e,(base,groups,fan,raw) in enumerate(records,1):m.append_leaf(mf.leaf(e,base,len(fan),raw,mf.fields(groups,fan)))
    for e,(base,groups,fan,raw) in enumerate(records):rows.append((base,groups,fan,raw,tuple(inclusion_path(m.at(len(records)),e))))
    # Exercise the identical RV32 binary on a deliberately conditional, non-public synthetic journal only.
    trust,images,_,_,_,real_fan,real_views,_,_=inputs('go',144);end=base+len(fan);raw=records[-1][3];E=len(records)
    fan=real_fan[:80]+pack('>QI',end,E)+bytes(32)+raw+m.root()
    views=real_views[:72]+pack('>QQ',E,end)+raw+bytes(64);home=geo.AREA/'conditional-edge';home.mkdir(exist_ok=True)
    (home/'joint.journal').write_bytes(geo.issued.statement(fan,views))
    for t in (0,1,5,E):
        job,expected,_,_=geo.job(trust,images,fan,views,rows[:t],t)
        (home/'input').write_bytes(job)
        runner=Path('tmp/large-original-source-2026-11-22/target/release/run_source_cost')
        process=subprocess.run([runner,geo.AREA/'guest.bin',home/'input',home/'result',JOINT,home/'joint.journal'],
            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True,env=env(Path('tmp'),1))
        require((home/'result').read_bytes()==expected.journal(),'actual conditional guest residual output mismatch')
        (home/(str(t)+'.log')).write_bytes(process.stdout)
    print(checks,'independent historical gap/geometry outcomes;',count,'nonempty synthetic residual classes; four conditional executions, zero synthetic receipts')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--case');p.add_argument('--n',type=int);a=p.parse_args()
    if a.case:
        s=geo.cold_sample(a.case,a.n);v=check_index(s.archive)
        (s.folder/'keys-check.json').write_text(json.dumps({'checked':v})+'\n');print(a.case,v)
    else:run()
