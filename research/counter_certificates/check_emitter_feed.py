"""Check the conditional emitter feed on original signed Go/Sabre histories and price genuine matched controls."""

import argparse
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

from build_byte_row_projection import ROOT as PRIOR
from build_emitter_feed import ROOT,HOST,ID,run as guest
from byte_row_projection import encode_plan
from check_byte_row_projection import guards
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from emitter_feed_service import Source,delivery,read
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from native_reorder_tape import take
from packed_digit_runs import require
import rank_envelope_batch as raw
import shared_window_codec as codec
import shared_window_genesis_head as signed
from shared_window_service import read_questions


def inputs(case,n):
    s=obtain(case,n);records=s.raw[:n];labels=s.labels[:n]
    casepath=PRIOR/(case+str(n));job=casepath/('complete.job' if n==49152 else 'exact.job')
    with job.open('rb') as f:
        require(take(f,8)==b'BYpgJob1','wrong original comparison job')
        get=lambda:int.from_bytes(take(f,4),'big')
        pages=get();shapes=[]
        for _ in range(pages):
            for _ in range(get()):
                size,nd=get(),get();shape=take(f,nd);row=take(f,size)
                require(row==records[len(shapes)],'original projection row mismatch')
                shapes.append(shape)
        require(not f.read(1) and len(shapes)==n,'this comparison fixture must have all rows projected')
    dates=[v.size for v in s.views['ordinary'][1:]]
    return s,records,shapes,labels,dates


def prepare(case,n,mode,execute=False):
    s,records,shapes,labels,dates=inputs(case,n)
    now=perf_counter();src=Source(records,shapes,labels,dates,mode)
    area=ROOT/(case+str(n))/mode;area.mkdir(parents=True,exist_ok=True)
    job=area/'native.job';job.write_bytes(src.job);job.with_suffix('.journal').write_bytes(src.journal)
    report=dict(policy=s.trust.policy.hex(),native_root=src.tree.root().hex(),epoch_roots=[c.root.hex() for c in src.cuts],
                original_records=len(records),emitting_rows=sum(bool(set(v)) for v in labels),
                emitted_occurrences=sum(len(set(v)) for v in labels),groups=sum(len(c.proposed) for c in src.cuts),
                stored_leaf_fields=sum(len(c.keep) for c in src.cuts),stored_group_fields=sum(len(c.groups) for c in src.cuts),
                group_proposal_members=sum(len(c.proposed[k]) for c in src.cuts for k in c.groups),
                fully_visible=sum(not v for v in shapes),source_job_bytes=len(src.job),
                elapsed_prepare_seconds=perf_counter()-now,comparison_shape_sha256=sha256(b''.join(shapes)).hexdigest())
    require(src.tree.root()==s.tree.at(n).root,'different authentic original RFC tree')
    if execute:report['hardware_guest_execution']=guest(job,'execute')
    (area/'prepared.json').write_text(json.dumps(report,indent=2)+'\n')
    return src,s,area,report


def profiles(case,n):
    if n==49152:
        base=Path('tmp/go-scaled-direct-2026-11-22')
        for name in ('tip-single','mixed-256','previous-210'):
            f=base/name
            yield name,'ordinary',f/'request',f/'golden'
    else:
        root=PRIOR/(case+str(n))
        for role in ('ordinary','grouped'):
            for stop,kind in ((16,'few'),(n,'few'),(n,'all')):
                name=f'{role}-{stop}-{kind}';f=root/name
                if f.is_dir():yield name,role,f/'req',f/'expected'


def geometry(case,n,modes):
    _,rows,shapes,labels,dates=inputs(case,n)
    area=ROOT/(case+str(n));area.mkdir(parents=True,exist_ok=True);result={}
    for mode in modes:
        src=Source(rows,shapes,labels,dates,mode)
        result[mode]=dict(positions=sum(len(c.keep) for c in src.cuts),group_digests=sum(len(c.groups) for c in src.cuts),
                          group_memberships=sum(len(c.proposed[k]) for c in src.cuts for k in c.groups))
    (area/'geometry.json').write_text(json.dumps(result,indent=2)+'\n');print(result)


def prediction(case):
    guard,axes=guards(case,sparse_predicate=True)
    return guard,axes[:2] if axes else None


def check(case,n,mode,*,execute=False,cold=False,fast=False):
    src,s,area,stats=prepare(case,n,mode,execute)
    verified=area/'native.verified'
    if cold:
        require(verified.read_bytes()==src.journal,'unverified local source')
        receipt=(area/'native.receipt').read_bytes();installed=None
    else:
        receipt=b'';installed=src.journal
    signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    guard,axes=prediction(case)
    report={}
    for name,role,qfile,gold in profiles(case,n):
        q=read_questions(codec.decode(qfile.read_bytes()))
        level=max((v[0] for v in q),default=0);dates=src.dates[:level]
        obj=delivery(src,dates,q,signal,receipt)
        if fast:
            import zstandard
            wire=b'RZ1'+zstandard.ZstdCompressor(level=9).compress(caps.encode(obj));kind='zstd9'
        else:wire,kind=best_transport(obj)
        t=perf_counter()
        answers,work=read(s.trust,role,dates,q,transport(wire),ID.read_text().strip(),HOST,guard,s.notes,
                          predicate=axes,installed=installed)
        timing=perf_counter()-t
        require(caps.encode([sha256(caps.encode(a)).digest() for a in answers])==gold.read_bytes(),'different historical output')
        report[name]=dict(queries=len(q),wire_bytes=len(wire),codec=kind,verified_seconds=timing,**work)
        print(case,n,mode,name,len(wire),work['transmitted_leaves'],work['transmitted_groups'],work['raw_sibling_bytes'],flush=True)
        if cold or mode=='mixed':
            dest=area/name;dest.mkdir(exist_ok=True)
            (dest/('cold' if cold else 'local')).write_bytes(wire)
            for file,value in [('req',qfile.read_bytes()),('expected',gold.read_bytes()),('dates',caps.encode(dates))]:
                (dest/file).write_bytes(value)
        if cold:
            checked=subprocess.run([sys.executable,Path(__file__).resolve(),'child',case,str(n),mode,
                                    '--profile',name,'--role',role],capture_output=True,check=True)
            require(checked.stdout==gold.read_bytes(),'detached native output mismatch')
    (area/('cold.json' if cold else 'local.json')).write_text(json.dumps(dict(
        cryptographic_receipt=cold,independent_guest_execute=(area/'native.executed').is_file(),cases=report),indent=2)+'\n')


def child(case,n,mode,profile,role):
    d=ROOT/(case+str(n))/mode/profile
    _,trust,_,_,_,go=config(case);guard,axes=prediction(case)
    q=read_questions(codec.decode((d/'req').read_bytes()));dates=caps.decode((d/'dates').read_bytes())
    ans,_=read(trust,role,dates,q,transport((d/'cold').read_bytes()),ID.read_text().strip(),HOST,guard,go,predicate=axes)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(a)).digest() for a in ans]))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','geo','price','child'))
    p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int);p.add_argument('mode',nargs='?',default='mixed')
    p.add_argument('--execute',action='store_true');p.add_argument('--cold',action='store_true');p.add_argument('--fast',action='store_true')
    p.add_argument('--profile');p.add_argument('--role',default='ordinary');a=p.parse_args()
    if a.action=='geo':geometry(a.case,a.n,('all','emit','groups','mixed'))
    elif a.action=='child':child(a.case,a.n,a.mode,a.profile,a.role)
    elif a.action=='prepare':print(prepare(a.case,a.n,a.mode,a.execute)[3])
    else:check(a.case,a.n,a.mode,execute=a.execute,cold=a.cold,fast=a.fast)
