"""Execute, seal and independently query the original raw and issued scope of a sparse recursive continuation."""

from argparse import ArgumentParser
from bisect import bisect_left
from copy import deepcopy
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import batch_spine_receipt_read as api
import batch_spine_source as seed
from batch_spine_step import norm,prepare
from build_batch_spine_step import AREA,ID,PROGRAM
from check_batch_spine_receipt import trust_config
from check_matched_vindex_pages import save_report
from check_ordered_catalog_cut_source import stock
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import decode,encode
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best,unpack
from packed_digit_runs import require
from public_repair_service import wire
from rank_page_cover import Directory
from shared_window_genesis_head import prove as signed_prefix


HERE=Path(__file__).resolve()


def job(case,start,stop,previous):
    dates=seed.prepare(case,464 if case=='sabre' else 144).dates
    a,b=dates.index(start)+1,dates.index(stop)+1
    migration=previous is None
    prior=seed.AREA/(case+str(start))/'receipt' if migration else Path(previous)
    require(prior.is_file(),"missing the genuine seed or prior continuation")
    task=prepare(case,a,b,prior,migration=migration)
    folder=AREA/(case+str(start)+'-'+str(stop));folder.mkdir(parents=True,exist_ok=True)
    return task,folder


def execute(case,start,stop,previous,threads,negative):
    j,d=job(case,start,stop,previous)
    for name,data in (('input',j.job),('expected',j.expected),('full-input',j.direct)):
        (d/name).write_bytes(data)
    full=stock(['execute',seed.PROGRAM,d/'full-input',d/'full-journal',j.source_parent],d,'from-genesis',threads)
    require((d/'full-journal').read_bytes()==j.target,"from-genesis guest produced a different genuine release")
    def check(label,path,parents,out,ok):
        return stock(['execute',PROGRAM,path,out,*parents],d,label,threads,success=ok)
    parents=[j.prior,j.source_parent]
    run=check('suffix',d/'input',parents,d/'journal',True)
    require((d/'journal').read_bytes()==j.expected and norm(j.expected,j.step,j.full)==j.target,
            'source-bound step changed original held or historical scope')
    bad=[]
    if negative:
        for kind,idx in j.offsets.items():
            data=bytearray(j.job);data[idx]^=1
            path=d/('bad-'+kind);path.write_bytes(data)
            if kind=='step_identity' and previous is None:
                # The seed has no recursive identity. The new journal must expose this claimed identity to enrollment.
                check('other-enrollment',path,parents,d/'other-journal',True)
                try:norm((d/'other-journal').read_bytes(),j.step,j.full)
                except ValueError:bad.append('unregistered-live-output')
                else:raise AssertionError('unregistered program provenance')
            else:
                check('reject-'+kind,path,parents,d/'invalid',False);bad.append(kind)
        for kind,p in [('missing-old',parents[1:]),('missing-original',parents[:1])]:
            check('reject-'+kind,d/'input',p,d/'invalid',False);bad.append(kind)
    cost=dict(old_receipt=j.prior.stat().st_size,old_receipt_sha256=sha256(j.prior.read_bytes()).hexdigest(),
              original_receipt=j.source_parent.stat().st_size,original_sha256=sha256(j.source_parent.read_bytes()).hexdigest(),
              seed_image=j.full.hex(),step_image=j.step.hex(),public=sha256(j.expected).hexdigest(),
              old_epoch=j.start,new_epoch=j.stop,old_right=start,new_right=stop,
              suffix_input=len(j.job),full_input=len(j.direct),suffix=run,from_genesis=full,
              invalid_scopes_rejected=bad,affinity=sorted(os.sched_getaffinity(0)))
    save_report(d/'execute.json',cost);print(d.name,run['user_cycles'],full['user_cycles'],len(bad),flush=True)


def seal(case,start,stop,previous,threads):
    j,d=job(case,start,stop,previous)
    require((d/'input').read_bytes()==j.job and (d/'journal').read_bytes()==j.expected,"first execute the enrolled continuation")
    out=d/'receipt';pending=d/'pending.receipt'
    with (d/'proof.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not out.exists():
            if not pending.exists():
                st=stock(['prove',PROGRAM,d/'input',pending,'succinct',j.prior,j.source_parent],d,'prove',threads)
                st.update(affinity=sorted(os.sched_getaffinity(0)),parent_sha256=sha256(j.prior.read_bytes()).hexdigest(),
                          original_sha256=sha256(j.source_parent.read_bytes()).hexdigest())
                save_report(d/'proof.json',st)
            require(verified_journal(seed.HOST,j.step.hex(),pending)==j.expected,"unresolved continuation proof")
            pending.replace(out)
        require(verified_journal(seed.HOST,j.step.hex(),out)==j.expected,"different archived receipt")
    print('sealed',d.name,out.stat().st_size,sha256(out.read_bytes()).hexdigest(),flush=True)


def receive(cfg,queries,encoded):
    trust,host,notes,step,full=cfg
    tag,proof,sig,materials=unpack(encoded)
    require(tag in (b'SpStal01',b'SpStal02') and len(queries)==len(materials),"wrong sparse source role")
    with TemporaryDirectory() as t:
        path=Path(t)/'stock';path.write_bytes(proof)
        journal=verified_journal(host,step,path)
    scope=norm(journal,bytes.fromhex(step),bytes.fromhex(full))
    signed=seed.bind(scope,Trust(*trust),sig,notes,compact=tag==b'SpStal02')
    return [signed,[api.read(scope,q,p) for q,p in zip(queries,materials,strict=True)]]


def read(case,start,stop,previous):
    j,d=job(case,start,stop,previous)
    actual=verified_journal(seed.HOST,j.step.hex(),d/'receipt')
    require(actual==j.expected,"wrong resolved source role")
    jobview=SimpleNamespace(cuts=j.trace.cuts[:j.stop+1],history=j.history,records=j.trace.records)
    trust,host,notes,_=trust_config(case);cfg=[trust,host,notes,j.step.hex(),j.full.hex()]
    from check_version_page_service import load
    from rfc_catalog_query import consistency_path
    source_raw=load('sabre' if case=='sabre' else 'go49152')[3]
    sig=list(j.trace.original.signed)
    require(source_raw.at(sig[1]).root==sig[2] and source_raw.at(stop).root==j.raw.root(),
            "different original raw source for a certified step")
    sig[3]=list(consistency_path(source_raw.at(sig[1]),stop))
    signed=seed.bind(j.target,j.trace.original.trust,sig,notes)
    qs=[];data=[];gold=[]
    for c in jobview.cuts:
        keys=sorted(j.trace.original.names)
        hot=max(keys,key=lambda k:bisect_left(j.trace.original.names[k],c.end))
        chosen=list(dict.fromkeys([hot,keys[0],keys[-1],b'!!absent!!']))
        for k in chosen:
            for lo,hi in ((0,c.end),(c.end//4,c.end*3//4),(c.end,c.end)):
                for latest in (False,True):
                    q=[c.epoch,c.end,c.raw,k,lo,hi,latest,c.root()]
                    evidence=api.evidence(jobview,j.archive,j.raw,q)
                    ps=j.trace.original.names.get(k,[])
                    matches=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                    if latest:matches=matches[-1:]
                    want=[[p,j.trace.records[p]] for p in matches]
                    require([[p,v] for p,v in api.read(j.target,q,evidence)]==want,"incorrect original historical interval")
                    qs.append(q);data.append(evidence);gold.append(want)
    cert=(d/'receipt').read_bytes()
    def fresh(configuration,requests,payload,ok=True):
        with TemporaryDirectory() as temp:
            root=Path(temp);(root/'registered').write_bytes(encode(configuration));(root/'questions').write_bytes(encode(requests))
            proc=subprocess.run([sys.executable,HERE,'cold',root/'registered',root/'questions'],input=payload,
                                cwd=root,capture_output=True)
            require((proc.returncode==0)==ok,"incorrect independent acceptance of a sparse source statement")
            return decode(proc.stdout) if ok else None
    packet=wire([b'SpStal01',cert,sig,data])
    require(fresh(cfg,qs,packet)==[signed,gold],"detached historical results changed")
    forged=list(cfg);forged[-1]=('00'*32)
    fresh(forged,qs[:1],wire([b'SpStal01',cert,sig,data[:1]]),False)
    altered=deepcopy(data[0]);altered[0][4]=bytes(32)
    fresh(cfg,qs[:1],wire([b'SpStal01',cert,sig,[altered]]),False)
    fresh(cfg,qs[:1],wire([b'SpStal01',j.prior.read_bytes(),sig,data[:1]]),False)
    compact=signed_prefix(j.trace.original.trust.origin,sig,source_raw,stop,notes,digest_only=True)
    core=best_transport(cert)[0]
    small=[]
    for want_epoch in (j.start,j.stop):
        i=next(i for i,q in enumerate(qs) if q[0]==want_epoch and q[6] and q[4]==0 and q[5]>0 and gold[i])
        packet,_=best([b'SpStal02',cert,compact,[data[i]]],core)
        require(fresh(cfg,[qs[i]],packet)==[signed,[gold[i]]],"wrong true cold singleton")
        small.append([qs[i][1],len(packet)])
    save_report(d/'queries.json',dict(queries=len(qs),whole_batch_wire=len(wire([b'SpStal01',cert,sig,data])),
                original_signed_size=signed,answers=sha256(encode(gold)).hexdigest(),receipt=len(cert),
                independent_cold_cost_by_epoch=small,negative_cases=3))
    print(d.name,len(qs),small,flush=True)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='cold':
        cfg,qs=map(lambda p:decode(Path(p).read_bytes()),sys.argv[2:])
        sys.stdout.buffer.write(encode(receive(cfg,qs,sys.stdin.buffer.read())))
    else:
        p=ArgumentParser();p.add_argument('action',choices=('execute','seal','read'));p.add_argument('case',choices=('sabre','go'))
        p.add_argument('start',type=int);p.add_argument('stop',type=int);p.add_argument('--previous')
        p.add_argument('--threads',type=int,default=10);p.add_argument('--negative',action='store_true')
        a=p.parse_args()
        if a.action=='execute':execute(a.case,a.start,a.stop,a.previous,a.threads,a.negative)
        elif a.action=='seal':seal(a.case,a.start,a.stop,a.previous,a.threads)
        else:read(a.case,a.start,a.stop,a.previous)
