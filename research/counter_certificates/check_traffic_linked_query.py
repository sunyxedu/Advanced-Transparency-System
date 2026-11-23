"""Detached genuine small signed-source historical query, with the full normalized bootstrap charged."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from build_raw_row_projection import HOST
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
import external_prefix_caps as caps
from measure_run_source_controls import source_manifest
from measure_traffic_linked_directory import OUT,prepare_frames,run
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import rank_envelope_batch as rank
import rank_inferred_batch as inferred
import shared_manifest_source as original
from shared_window_service import read_questions
import shared_window_codec as codec
from temporal_patricia_service import _meta
from traffic_aware_archive import Routes
from traffic_linked_directory import HistoricalOrder,answer,decode
from traffic_linked_query import demand,normalized,receive,sources,from_original
from ct_balance_log import route


def producer(s,kind,q,area):
    r=Routes((area/'routes').read_bytes());names=sorted(r.born)
    metrics=json.loads((area/'metrics.json').read_text())
    nodes,hashes,_,roots=decode((area/metrics['best_layout']).read_bytes(),names)
    order=HistoricalOrder.load((area/'order').read_bytes(),r.born,len(roots)-1)
    jobs,pins,_,n=demand(kind,s.sources[kind],s.views[kind],q)
    proofs=[];seen={};ids=[];items=[];forests={};positions={}
    for name in sorted(jobs):
        k=route(name);path=answer(nodes,hashes,roots,r,order,len(roots)-1,k);out=None
        if path is not None:
            owner,nxt,h,steps=path;out=[owner.to_bytes(32,'big'),nxt.to_bytes(32,'big'),h,steps]
        wire=caps.encode(out)
        if wire not in seen:seen[wire]=len(proofs);proofs.append(out)
        ids.append(seen[wire]);_,versions=s.ordinary.versions.get(k,((),()))
        item=versions[-1] if versions else None;items.append(_meta(item.item if item else None))
        forests[name]=[item.history] if item else []
        positions[name]=rank.batch_positions(forests[name],jobs[name])
    inner,_=inferred.encode(s.tree.at(n),forests,jobs,positions,pins,s.raw,derive_roots=True,bulk=True)
    plain,_=inferred.encode(s.tree.at(n),forests,jobs,positions,pins,s.raw,derive_roots=False,bulk=True)
    return [b'TAkeys01',proofs,ids,items,inner],plain


def drive(case,n):
    s=obtain(case,n);ms=source_manifest(s);frames=normalized(ms);label=case+str(n)
    meta=dict(origins='actual original signed CARRY receipt and native old releases',training_early=1)
    material=prepare_frames(frames,1,meta)
    run(label,material,'heaviest','birth-rfc')
    area=OUT/label/'heaviest-birth-rfc-linked';app=OUT/label/'service';app.mkdir(exist_ok=True)
    seal=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(ms))/'source.receipt'
    evidence=[seal.read_bytes(),s.signature,original.encode(ms),(area/'transitions').read_bytes()]
    receipt_context=len(best_transport(evidence)[0]);table={}
    for role in ('ordinary','grouped'):
        for task in ('few','all'):
            name=f'{role}-{n}-{task}';given=Path('tmp/byte-row-projection-2026-11-23')/label/name
            asked=(given/'req').read_bytes();gold=(given/'expected').read_bytes()
            q=read_questions(codec.decode(asked));body,plain=producer(s,role,q,area)
            (app/(name+'.req')).write_bytes(asked);result={}
            for mode,offer,query in (('linked',[b'TAservice1',*evidence,body],body),
                    ('manifest',[b'TAoriginal',*evidence[:3],plain],plain)):
                cold,method=best_transport(offer);name_wire=name+('.wire' if mode=='linked' else '.manifest')
                (app/name_wire).write_bytes(cold);store,_,_,_,_,notes=config(case)
                stock=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
                with TemporaryDirectory() as tmp:
                    root=Path(tmp)
                    for f in (store/'trust',notes,stock,app/(name+'.req'),app/name_wire):
                        dest=root/f;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(f.resolve())
                    env={**os.environ,'RAYON_NUM_THREADS':'1','GOMAXPROCS':'1'}
                    env.pop('RISC0_DEV_MODE',None)
                    c=subprocess.run([sys.executable,Path(__file__).resolve(),'child',case,str(n),role,task,'--mode',mode],
                                     cwd=root,env=env,capture_output=True)
                    if c.returncode:raise ValueError(c.stderr.decode())
                require(c.stdout==gold,'different genuinely authenticated old-window results')
                result[mode]=dict(cold=len(cold),codec=method,query_only=len(best_transport(query)[0]),fresh=json.loads(c.stderr))
            table[name]=dict(queries=len(q),golden=sha256(gold).hexdigest(),**result)
    (app/'checked.json').write_text(json.dumps(dict(verified='original CARRY, all manifest rows, chronological layout transitions',
        receipt_bytes=seal.stat().st_size,framed_transitions=len(evidence[-1]),compressed_bootstrap=receipt_context,
        cases=table),indent=2)+'\n');print(label,table,flush=True)


def child(case,n,role,task,mode):
    app=OUT/(case+str(n))/'service';name=f'{role}-{n}-{task}'
    start=perf_counter();q=read_questions(codec.decode((app/(name+'.req')).read_bytes()))
    _,trust,_,_,_,go=config(case)
    if mode=='linked':
        tag,seal,signature,proof,steps,body=transport((app/(name+'.wire')).read_bytes());require(tag==b'TAservice1','wrong source format')
        source,roots=sources(trust,HOST,go,seal,signature,proof,steps);a=receive(role,source,roots,q,body)
    else:
        tag,seal,signature,proof,body=transport((app/(name+'.manifest')).read_bytes());require(tag==b'TAoriginal','wrong control')
        with TemporaryDirectory() as path:
            f=Path(path)/'source.receipt';f.write_bytes(seal);source=original.verify(trust,f,HOST,signature,proof,go)
        a=from_original(role,source,q,body)
    print(json.dumps(dict(seconds=perf_counter()-start,normalized_frames=len(source.manifests),
                          head_changes=sum(len(m.rows) for m in source.manifests),actual_raw_replay=0)),file=sys.stderr)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in a]))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('check','child'));p.add_argument('case')
    p.add_argument('n',type=int);p.add_argument('role',nargs='?');p.add_argument('task',nargs='?')
    p.add_argument('--mode',choices=('linked','manifest'),default='linked');v=p.parse_args()
    if v.action=='child':child(v.case,v.n,v.role,v.task,v.mode)
    else:drive(v.case,v.n)
