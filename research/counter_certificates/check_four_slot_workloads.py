"""Reopen byte-accurate four-slot Merkle roots fitted on original CT and sumdb current-head traffic."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from balance_radix import Head
from check_named_prefix_patricia import AREA,calendar,inputs,trace
from ct_balance_log import route
import external_prefix_caps as caps
from four_slot_archive import Store,reload,verify
from four_slot_publisher import Canonical,Frozen,Geometry
from named_prefix_patricia import Archive,Layout,LEXICAL
from packed_digit_runs import require
import single_posting_merkle as native


OUT=Path('tmp/four-slot-native-2026-11-23')
SAMPLES={'go':49152,'sabre':8192,'argon':24576}


def prepare(case,n,width):
    rows,labels,leaves,sample,trust,_=inputs(case,n);dates=calendar(case,n,width)
    _,edits,views,_,_=trace(labels,leaves,sample,trust,dates)
    known=json.loads((AREA/(case+str(n))/'results.json').read_text())
    sig=sha256(b''.join(v.raw+v.mapping for v in views)).hexdigest()
    require(sig==known['calendars'][str(width)]['original_raw_plus_native_map_stream_sha256'] and
            known['signed_prefix']==sample.tree.at(n).root.hex(),'different genuine raw or semantic source')
    packed=[[[name,k,h.last,h.count,h.posting] for name,k,h in step] for step in edits]
    value=[dates,packed,[v.mapping for v in views],sig,sample.signed_size,sample.tree.at(n).root]
    OUT.mkdir(exist_ok=True,parents=True);(OUT/(case+str(width)+'.input')).write_bytes(caps.encode(value))
    print(case,n,len(edits),sum(map(len,edits)),sig,flush=True)


def load(case,width):
    dates,packed,native_roots,sig,high,prefix=caps.decode((OUT/(case+str(width)+'.input')).read_bytes())
    frames=[[(name,k,Head(l,c,h)) for name,k,l,c,h in step] for step in packed]
    expected=json.loads((AREA/(case+str(dates[-1]))/'results.json').read_text())
    require(sig==expected['calendars'][str(width)]['original_raw_plus_native_map_stream_sha256'] and
            prefix.hex()==expected['signed_prefix'],'unmatched original input capsule')
    return dates,frames,native_roots,dict(raw=dates[-1],signed_size=high,raw_hash=prefix.hex(),original_native=sig)


def measure(case,width,axis,mode):
    dates,frames,true_roots,origin=load(case,width);layout=Layout(0 if axis=='hash' else LEXICAL)
    seed=next((i+1 for i,n in enumerate(dates) if n>=128),len(dates))
    if mode.startswith('future-'):fit=len(frames);switch=0;method=mode[7:]
    elif mode.startswith('early-'):fit=seed;switch=seed;method=mode[6:]
    elif mode.startswith('half-'):fit=len(frames)//2;switch=fit;method=mode[5:]
    else:fit=0;switch=None;method=None
    names={};activity={}
    for e,step in enumerate(frames[:fit]):
        for name,k,h in step:names[k]=name;activity[k]=activity.get(k,0)|(1<<e)
    start=process_time();physical=Store(layout);base=Archive(Geometry(layout))
    canonical=Canonical(base,'radix4' if method else mode,physical);frozen=None;train_time=0
    live={};compute=[];ancestral=[];format_counts=[];root_work=[];scanned=0
    for e,edits in enumerate(frames):
        before=dict(physical.calls);old_fork=len(physical.forks);old_leaves=len(physical.leaves)
        for name,k,h in edits:live[k]=(name,k,h)
        if switch is not None and e==switch:
            t=process_time();frozen=Frozen(names,activity,layout,method,store=physical);train_time=process_time()-t
            rows=list(live.values());scanned=len(rows)
            frozen.append(rows)
        elif frozen is not None:frozen.append(edits)
        else:
            base.append(edits);physical.roots.append(canonical.emit(base.roots[-1]))
        compute.append([physical.calls[m]-before.get(m,0) for m in (1,2,3,4)])
        root_work.append((len(physical.leaves)-old_leaves,len(physical.forks)-old_fork))
    cpu=process_time()-start
    if mode=='binary' and axis=='hash':
        require([physical.root(e) for e in range(len(true_roots))]==true_roots,'different genuine unmodified BMFORK01 history')
    fcount=Counter(s.arity for s,c in physical.forks)
    unique_blocks=2*len(physical.leaves)+sum((2+(m==4))*v for m,v in fcount.items())
    attempted=sum((2+(m==4))*v for m,v in physical.calls.items())
    if mode.startswith('future-'):
        require(unique_blocks-2*len(physical.leaves)==frozen.plan_cost,'replayed layout and precomputed local optimum differ')
    area=OUT/f'{case}{width}'/f'{axis}-{mode}';area.mkdir(exist_ok=True,parents=True)
    tape,storage=physical.packed();file=area/'directory';file.write_bytes(tape)
    expected=[physical.root(e) for e in range(len(frames)+1)]
    del physical,canonical,base,frozen
    archived=reload(file.read_bytes())
    require([archived.root(e) for e in range(len(frames)+1)]==expected,'wrong repacked native roots')
    truth={};totals=Counter();rare=Counter();proof_hash=sha256();names_ever=sorted({(k,name) for step in frames for name,k,h in step})
    sampled=Random(937);max_terms=0;total_queried_bytes=0;max_proof=0;all_leaves=len(names_ever)
    frequency=Counter(k for step in frames for _,k,h in step);popular=max(names_ever,key=lambda pair:(frequency[pair[0]],pair[0]))[1]
    for e,edits in enumerate(frames,1):
        for name,k,h in edits:
            truth[k]=h
            proof=archived.proof(e,name)
            require(verify(layout,expected[e],name,proof)==h,'incorrect original head at its release')
        sample=(sampled.choice(edits)[0] if edits else popular)
        near=sample+b'~miss' if len(sample)<1019 else b'not-in-four-slot-test'
        batch=(popular,sample,sampled.choice(names_ever)[1],near)
        for j,key in enumerate(batch):
            packet=archived.proof(e,key);ws={};target=truth.get(route(key))
            require(verify(layout,expected[e],key,packet,statistics=ws)==target,'incorrect historical inclusion or absence')
            proof_hash.update(packet);totals.update(ws);rare['hit' if target is not None else 'absent']+=1
            total_queried_bytes+=len(packet);max_proof=max(max_proof,len(packet));max_terms=max(max_terms,ws.get('depth',0))
    modes=dict(hash_requests={str(k):sum(x[k-1] for x in compute) for k in (1,2,3,4)},
               unique_by_arity={str(k):fcount[k] for k in (2,3,4)})
    result=dict(**origin,axis=axis,mode=mode,releases=len(frames),keys=all_leaves,changed_leaves=sum(map(len,frames)),
                fork_blocks=unique_blocks-2*sum(x[0] for x in root_work),cached_sha_blocks=unique_blocks,requested_sha_blocks=attempted,
                storage=storage,bytes=len(tape),fit_epochs=fit,first_fitted_release=(switch+1 if switch is not None else None),
                future_fitted=mode.startswith('future-'),rebuild_heads=scanned,training_cpu=train_time,publish_cpu=cpu,**modes,
                timed_scope='native publishing with common source updates already available',
                point_samples=4*len(frames),checked_historical_positives=sum(map(len,frames)),sample_types=dict(rare),
                mean_point_bytes=total_queried_bytes/(4*len(frames)),max_point_bytes=max_proof,deepest_sample=max_terms,
                mean_words=totals['siblings']/(4*len(frames)),mean_verifier_blocks=totals['blocks']/(4*len(frames)),
                roots_digest=sha256(b''.join(expected)).hexdigest(),archive_digest=sha256(tape).hexdigest(),
                checked_proofs=proof_hash.hexdigest(),fresh_physical=[list(v) for v in root_work])
    (area/'measured.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,width,axis,mode,result['fork_blocks'],unique_blocks,len(tape),round(result['mean_point_bytes'],1),round(cpu,3),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','measure'));p.add_argument('case',choices=tuple(SAMPLES))
    p.add_argument('width',type=int);p.add_argument('--n',type=int)
    p.add_argument('--axes',nargs='+',default=('hash','lex'));p.add_argument('--modes',nargs='+',
        default=('binary','radix4','paired','future-flat','future-binary','future-best','early-best','half-best'))
    a=p.parse_args()
    if a.action=='prepare':prepare(a.case,a.n or SAMPLES[a.case],a.width)
    else:
        for axis in a.axes:
            for mode in a.modes:measure(a.case,a.width,axis,mode)
