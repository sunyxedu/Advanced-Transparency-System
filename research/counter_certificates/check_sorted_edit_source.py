"""Run genuine incremental sorted-source receipts, matched from-genesis controls and detached queries."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from time import perf_counter

import check_shared_window_service as original
from check_extended_source_queries import questions
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from original_extension_indexes import build_case
import shared_window_codec as codec
import snapshot_window_service as service
from snapshot_hash_archive import Archive
import sorted_edit_source as incremental


def load(case,end):
    return original.open128(case) if end==128 else build_case(case,end)


def prepare(a):
    s=load(a.case,a.end)
    archive=Archive()
    m=flat.Material(s,archive)
    ids=[c.size for c in m.cuts]
    start,stop=ids.index(a.start),ids.index(a.stop if a.stop is not None else a.end)
    home=a.root/a.case/str(a.end)
    static=Path('tmp/flat-sorted-source-2026-11-22')
    base=(static/'approved/flat_sorted_source.id').read_text().strip()
    build=a.root/'approved'
    step=(build/'sorted_edit_source.id').read_text().strip()
    previous=None
    assumptions=[]
    if a.parent:
        if a.parent=='bootstrap':
            path=static/(a.case if a.start==128 else a.case+str(a.start))/'receipt'
            prog=base
        else:
            path=home/a.parent/'receipt'
            prog=step
        previous=bytes.fromhex(prog),verified_journal(s.host,prog,path)
        assumptions.append(str(path))
    issuers=[]
    if not a.core:
        assert stop==len(m.frames)
        for kind in ('ordinary','grouped'):
            path=s.receipts[kind]
            issuers.append((bytes.fromhex(s.images[kind]),verified_journal(s.host,s.images[kind],path)))
            assumptions.append(str(path))
    edit=incremental.literal_edit
    if not a.literal:
        from sorted_batch_edit import generate
        edit=generate
    data,claim,witnesses=incremental.build(s,m,archive,bytes.fromhex(base),bytes.fromhex(step),
                                          start,stop,previous,issuers,edit)
    old=m.cuts[start]
    current=m.cuts[stop]
    d=home/a.job
    d.mkdir(parents=True,exist_ok=True)
    if (d/'receipt').exists() and (d/'input').read_bytes()!=data:
        raise ValueError('existing proved job has a different input')
    (d/'input').write_bytes(data)
    (d/'expected').write_bytes(claim)
    report=dict(host=str(s.host),binary=str(build/'sorted_edit_source.bin'),image=step,base_image=base,
                start=old.size,stop=current.size,before=old.count,after=current.count,directory_root=current.digest.hex(),
                assumptions=assumptions,source_issuers=len(issuers),bytes=len(data),witness_bytes=witnesses,
                opened_source_bytes=sum(map(len,m.openings[start:stop])),frames=stop-start,
                catalogue=m.catalogue.at(stop).root.hex())
    (d/'job.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def execute(a):
    d=a.root/a.case/str(a.end)/a.job
    j=json.loads((d/'job.json').read_text())
    env=dict(os.environ,RISC0_DEV_MODE='0',RAYON_NUM_THREADS=str(a.threads),OMP_NUM_THREADS=str(a.threads),
             RISC0_SERVER_PATH=str(Path('tmp/ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()))
    result={}
    for mode,dest,args in [('execute','executed',[]),('prove','receipt',['succinct'])]:
        if mode=='prove' and a.action=='execute':
            continue
        target=d/dest
        if mode=='prove' and target.exists():
            continue
        tmp=d/(dest+'.partial')
        now=perf_counter()
        with (d/(mode+'.log')).open('w') as log:
            subprocess.run([j['host'],mode,j['binary'],d/'input',tmp,*args,*j['assumptions']],env=env,
                           check=True,stdout=log,stderr=log)
        if mode=='execute':
            assert tmp.read_bytes()==(d/'expected').read_bytes()
        else:
            assert verified_journal(Path(j['host']),j['image'],tmp)==(d/'expected').read_bytes()
        tmp.replace(target)
        result[mode+'_seconds']=perf_counter()-now
    for op in ('execute','prove'):
        log=d/(op+'.log')
        if log.exists():
            result.update({k:int(v) for k,v in re.findall(r'(user_cycles|total_cycles|segments|receipt_bytes)=(\d+)',log.read_text())})
    if a.action=='prove':
        received=verified_journal(Path(j['host']),j['image'],d/'receipt')
        assert received==(d/'expected').read_bytes()==(d/'executed').read_bytes()
        result['verified_journal']=sha256(received).hexdigest()
        result['receipt_sha256']=sha256((d/'receipt').read_bytes()).hexdigest()
    (d/(a.action+'-result.json')).write_text(json.dumps(result,indent=2)+'\n')
    return result


def query(a):
    s=load(a.case,a.end)
    arc=Archive()
    m=flat.Material(s,arc)
    d=a.root/a.case/str(a.end)/a.job
    meta=json.loads((d/'job.json').read_bytes())
    receipt=(d/'receipt').read_bytes()
    statement=verified_journal(s.host,meta['image'],d/'receipt')
    base,step=bytes.fromhex(meta['base_image']),bytes.fromhex(meta['image'])
    inner=incremental.bound_payload(statement,base,step)
    old=Path('tmp/flat-sorted-source-2026-11-22')/(a.case if a.end==128 else a.case+str(a.end))/'receipt'
    assert verified_journal(s.host,meta['base_image'],old)==inner
    counts={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        context=caps.encode([receipt,prior,s.signature])
        approved=flat.bind(kind,s.trust,s.images[kind],prior,inner,s.signature,s.notes)
        checks={}
        for label,q in [('sparse',questions(s,kind,False)),('popular',questions(s,kind,True)),('all',s.requests[kind])]:
            value,_=service.build(s,m,arc,kind,q)
            body,_=codec.encode(value)
            expected=original.wanted(s,q)
            assert list(incremental.cold(kind,s.trust,meta['base_image'],meta['image'],s.images[kind],s.host,
                                         s.notes,q,context,codec.decode(body)))==list(expected)
            assert approved.anchor.last==m.cuts[-1]
            if label=='sparse':
                bad=[list(x) for x in q]
                bad[-1][-1]=bytes(32)
                reject(lambda:service.read(approved,bad,codec.decode(body)))
            checks[label]=dict(queries=len(q),returned=sum(map(len,expected)),proof_bytes=len(body))
        counts[kind]=checks
    reject(lambda:incremental.bound_payload(statement,bytes(32),step))
    reject(lambda:incremental.bound_payload(statement,base,bytes(32)))
    reject(lambda:incremental.bound_payload(b'EBcore01'+statement[8:],base,step))
    (d/'queries.json').write_text(json.dumps(counts,indent=2)+'\n')
    return counts


def reject(fn):
    try:
        fn()
    except (ValueError,AssertionError):
        return
    raise AssertionError('altered source accepted')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','query'))
    p.add_argument('case',choices=('sabre','go'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--start',type=int,default=0)
    p.add_argument('--stop',type=int)
    p.add_argument('--parent')
    p.add_argument('--literal',action='store_true')
    p.add_argument('--core',action='store_true')
    p.add_argument('--threads',type=int,default=6)
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    args=p.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'query':query}[args.action](args),sort_keys=True))
