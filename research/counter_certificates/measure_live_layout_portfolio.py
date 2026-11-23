"""Price clairvoyant and causal adaptive historical roots against the true two original fixed layout streams."""

import argparse
from bisect import bisect_left,bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_named_prefix_patricia import AREA as NAMED,inputs,calendar,trace
import external_prefix_caps as caps
from feature_patricia_archive import Disk,verify
from lazy_layout_portfolio import Publisher
from named_prefix_patricia import Layout,Archive,LEXICAL,Packed
import named_patricia_source as source
from term_interval_portfolio import dag_intervals,optimum,price


def reference_file(file):
    with file.open('rb') as f:
        disk=Packed(f)
        nodes=[(0,0,None)]
        for i in range(1,disk.leaves+disk.forks+1):
            v=disk.node(i)
            if v.head is None:
                assert disk.layout.fork(v.split,disk.digest(v.left),disk.digest(v.right))==v.digest
                nodes.append((v.left,v.right,v.digest))
            else:
                nodes.append((0,0,None))
        periods=dag_intervals([disk.ptr(e) for e in range(1,disk.epochs)],nodes)
        roots=[disk.root(e) for e in range(disk.epochs)]
    return periods,roots


def audit_reads(disk,roots,original,rows,labels,views,parts,dates,updates):
    all_pos=defaultdict(list)
    for p,names in enumerate(labels):
        for k in set(names):all_pos[k].append(p)
    popular=max(all_pos,key=lambda k:(len(all_pos[k]),k))
    known=sorted(all_pos);rng=Random(613);checks=sha256()
    qcount=returned=bytes_sent=0
    for e,n in enumerate([0,*dates]):
        assert disk.root(e)==roots[e]
        hit=rng.choice(updates[e-1])[0] if e and updates[e-1] else popular
        for i,name in enumerate((popular,hit,rng.choice(known),b'missing-portfolio.invalid')):
            cutoff=max(0,n-1) if i==2 else n
            q=name,cutoff,original.at(cutoff).root,max(0,cutoff-16),cutoff,i in (0,2)
            hist=parts.get(name,());j=bisect_right(hist,e,key=lambda v:v[0])
            part=hist[j-1][1] if j else None
            packet=source.response(disk,e,q,part,original.at(n),rows)
            actual=source.read(disk.layout,roots[e],views[e],q,packet,verify_point=verify)
            ps=all_pos[name];a,b=bisect_left(ps,q[3]),bisect_left(ps,q[4])
            expected=tuple((p,rows[p]) for p in ps[max(a,b-1) if q[-1] else a:b])
            assert actual==expected
            checks.update(caps.encode(actual))
            qcount+=1;returned+=len(actual);bytes_sent+=len(packet)
    return dict(questions=qcount,returned=returned,wire=bytes_sent,answer=checks.hexdigest())


def run(case,n,width,area):
    rows,labels,leaves,sample,trust,_=inputs(case,n)
    dates=calendar(case,n,width)
    _,updates,views,parts,_=trace(labels,leaves,sample,trust,dates)
    source_dir=NAMED/(case+str(n))
    periods=[];digests=[]
    area.mkdir(exist_ok=True,parents=True)
    for ref in ('0','lex'):
        p,roots=reference_file(source_dir/f'{width}-{ref}.directory')
        periods.append(p);digests.append(roots)
    before=process_time()
    off=optimum(len(dates),*periods)
    optimum_seconds=process_time()-before
    assert off.cost==price(off.choices,*periods)
    cores={}
    for role,layout in [('hash',Layout(0)),('name',Layout(LEXICAL))]:
        baseline=Archive(layout)
        before=process_time()
        for e,batch in enumerate(updates,1):
            result=baseline.append(batch)
            assert result==digests[role=='name'][e]
        cores[role]=dict(cpu=process_time()-before,forks=baseline.branches,leaves=baseline.leaves)
        cores[role]['original_archive']=(source_dir/f"{width}-{'0' if role=='hash' else 'lex'}.directory").stat().st_size
    report=dict(raw=n,signed_size=sample.signed_size,epochs=len(dates),classic=cores,oracle=off.cost,
                mandatory_forks=off.mandatory,oracle_cpu=optimum_seconds,sessions={})
    for tag,bias in [('balanced',(1,1)),('hash-biased',(1,4)),('name-biased',(4,1)),('offline',(1,1))]:
        writer=Publisher(bias=bias)
        before=process_time()
        for e,batch in enumerate(updates,1):
            value=writer.append(batch,force=off.choices[e-1] if tag=='offline' else None)
            assert value==digests[writer.mode][e]
        cpu=process_time()-before
        cost=price(writer.choices,*periods)
        assert writer.built_branches==cost
        if tag=='offline':
            assert cost==off.cost
        else:
            assert writer.fork_lower()<=off.cost and cost*min(bias)<=sum(bias)*off.cost
        dest=area/(tag+'.directory')
        with dest.open('wb') as f: writer.archive.packed(f)
        selected=[digests[0][0],*[digests[mode][i] for i,mode in enumerate(writer.choices,1)]]
        with dest.open('rb') as f:
            queries=audit_reads(Disk(f,8192),selected,sample.tree,rows,labels,views,parts,dates,updates)
        report['sessions'][tag]=dict(forks=cost,leaves=writer.archive.leaves,archive=dest.stat().st_size,
            native_compression_blocks=2*(cost+writer.archive.leaves),cpu=cpu,range_probes=sum(a.index.probes for a in writer.axes),
            native_fork_marks=writer.marks,certified_lower=writer.fork_lower(),chosen_hash=writer.choices.count(0),
            switches=sum(i!=j for i,j in zip(writer.choices,writer.choices[1:])),schedule=writer.choices,
            independently_verified_queries=queries)
        print(case,n,width,tag,cost,off.cost,round(cpu,3),flush=True)
        (area/'result.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('size',type=int)
    p.add_argument('width',type=int);p.add_argument('area',type=Path)
    a=p.parse_args();run(a.case,a.size,a.width,a.area)
