"""Time the strongest already-verified small indexed, byte and raw packets at identical old queries."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from build_byte_row_projection import ROOT,ID,HOST
import byte_row_projection as body
from check_extended_source_queries import native
from check_interleaved_cold_cost import cpu
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_source_cut_transport import TAG,transform,restore
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import licensed_record_projection as source
import licensed_projection_receiver as index
from multihead_repair_receiver import transport
from packed_digit_runs import require
import partial_raw_gap_service as gaps
from partial_wasm_guard import ROOT as GUARDS,sparse_evaluate
from registered_rows import VerifiedGroupSource
import request_dictionary_transport as dictionary
import request_issuance_delta as delta
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
import shared_window_service as views


ENTRY=Path(__file__).resolve()


def materialize():
    d=ROOT/'sabre464';s=obtain('sabre',464);profiles=json.loads((d/'strong-index-controls.json').read_bytes())
    for role,row in profiles.items():
        qfile=d/(role+'-464-few')/'req';req=qfile.read_bytes();qs=views.read_questions(codec.decode(req));dates=caps.decode((qfile.parent/'dates').read_bytes())
        byte=transport((qfile.parent/'cold').read_bytes());original=native(s,role,qs)
        link=signed.prove(s.trust.origin,s.signature,s.tree,464,s.notes,digest_only=True)
        family='original-dir-from-requests' if role=='ordinary' else 'original-dir-short-signature'
        view=([b'LPknownD',role,s.receipts[role].read_bytes(),link,delta.packet(b'LPknownD',original[-1],len(dates),qs,encode=True)]
              if role=='ordinary' else [b'BGdig001',s.receipts[role].read_bytes(),link,original[-1]])
        raw_family=min((k for k in row if k.startswith('literal-')),key=lambda k:row[k]['bytes']);layout=int(raw_family[-1])
        store=d/'indexed-timing'/role;store.mkdir(parents=True,exist_ok=True)
        for name,old,idx in [('byte',byte,2),(family,view,2 if role=='ordinary' else 1),
                             (raw_family,[b'RGfull01',byte[1],dates,layout,genesis.record_tape(s.raw,layout)],None)]:
            profile=row[name];obj=list(old);perm=profile['seal_shuffle']
            if perm>=0:obj[idx]=TAG+bytes([perm])+transform(obj[idx],perm)
            data=caps.encode(obj);method=profile['transport'];key='index' if name==family else 'literal' if idx is None else 'byte'
            if '/' in method:
                comp,tab=method.split('/');i=dictionary.NAMED.index(tab)
                blob=dictionary.encode(data,dictionary.dictionary(i,req,qs),i,dictionary.METHODS.index(comp),3)
            else:
                from multihead_repair_receiver import best_transport
                blob=best_transport(obj)[0]
            require(sha256(blob).hexdigest()==profile['hash'],'changed selected original cold envelope');(store/key).write_bytes(blob)
        (store/'req').write_bytes(req);(store/'dates').write_bytes(caps.encode(dates));(store/'expected').write_bytes((qfile.parent/'expected').read_bytes())


def child(role,mode):
    before=perf_counter_ns();c0=cpu();store,trust,_,_,_,go=config('sabre');p=Path('input');qwire=(p/'req').read_bytes()
    dates=caps.decode((p/'dates').read_bytes());qs=views.read_questions(codec.decode(qwire));wire=(p/'wire').read_bytes()
    obj=(caps.decode(dictionary.decode(wire,qwire,qs,False)[3:]) if wire.startswith(dictionary.TAG) else transport(wire))
    if mode!='index':
        guard=GUARDS/'sabre/guard-sparse/check';profile=json.loads((guard.parent/'profile.json').read_bytes())
        require(profile['policy']==trust.policy.hex() and profile['sha256']==sha256(guard.read_bytes()).hexdigest(),'wrong original guard')
        if mode=='byte':
            obj[2]=restore(obj[2]);result,_=body.read(trust,role,dates,qs,obj,ID.read_text().strip(),HOST,guard,go)
        else:
            tag,sig,calendar,k,tape=obj;require(tag==b'RGfull01' and calendar==dates,'different original full source')
            raw=genesis.records(tape,k,dates[-1]);leaves=[TreeHash.leaf(v) for v in raw];held,_=gaps.raw_context(trust,dates,qs,sig,leaves,go)
            labels=sparse_evaluate(guard,[(len(v),[(0,v)] if v else []) for v in raw]);result,_=gaps.answer(trust,role,dates,qs,held,leaves,labels,raw.__getitem__)
    elif role=='ordinary':
        obj[2]=restore(obj[2]);result=index.read_decoded('sabre',role,qs,obj)
    else:
        _,credential,sig,body_value=obj
        with TemporaryDirectory() as tmp:
            f=Path(tmp)/'old.receipt';f.write_bytes(restore(credential));journal=verified_journal(HOST,(store.parent/'final-registered_rows.id').read_text().strip(),f)
        last,state=source.issued_endpoint(role,trust,journal);n,root=signed.read_digest(trust.origin,state.size,state.raw,sig,go)
        result=views.verify(role,VerifiedGroupSource(trust.rules(),last,n,root),qs,body_value)
    wall=perf_counter_ns()-before;usage=cpu()-c0
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(x)).digest() for x in result]));print(json.dumps(dict(wall=wall,cpu=usage)),file=sys.stderr)


def bench(core,rounds):
    materialize();base=ROOT/'sabre464/indexed-timing';store,_,_,_,_,go=config('sabre');guard=GUARDS/'sabre/guard-sparse/check';out={}
    for role in ('ordinary','grouped'):
        o=base/role;modes=['byte','literal','index'];trials={k:[] for k in modes};exp=(o/'expected').read_bytes()
        for r in range(rounds):
            for mode in modes[r%3:]+modes[:r%3]:
                with TemporaryDirectory() as temp:
                    d=Path(temp);p=d/'input';p.mkdir()
                    for name,f in [('req',o/'req'),('dates',o/'dates'),('wire',o/mode)]: (p/name).symlink_to(f.resolve())
                    assets=[store/'trust',go]
                    if mode!='index':assets.extend((guard,guard.parent/'profile.json'))
                    if mode=='byte':assets.append(ID)
                    if mode=='index':assets.append(store.parent/('final-binary_issuances.id' if role=='ordinary' else 'final-registered_rows.id'))
                    if mode in ('byte','index'):assets.append(Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'))
                    for f in assets:
                        link=d/f;link.parent.mkdir(exist_ok=True,parents=True);link.symlink_to(f.resolve())
                    env=dict(os.environ,RAYON_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',GOMAXPROCS='1',PYTHONDONTWRITEBYTECODE='1');env.pop('RISC0_DEV_MODE',None)
                    run=subprocess.run(['taskset','-c',str(core),sys.executable,ENTRY,'child','--role',role,'--mode',mode],cwd=d,env=env,capture_output=True)
                    if run.returncode:raise RuntimeError(run.stderr.decode())
                    require(run.stdout==exp,'different true original output');trials[mode].append(json.loads(run.stderr))
        out[role]={m:dict(bytes=(o/m).stat().st_size,median_ms=median(x['wall'] for x in ts)*1e-6,
                          cpu_ms=median(x['cpu'] for x in ts)*1000,all_ms=[x['wall']*1e-6 for x in ts]) for m,ts in trials.items()}
        (base/'summary.json').write_text(json.dumps(dict(core=core,rounds=rounds,roles=out),indent=2)+'\n');print(role,out[role],flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=('bench','child'));a.add_argument('--role');a.add_argument('--mode')
    a.add_argument('--rounds',type=int,default=3);a.add_argument('--core',type=int,default=76);x=a.parse_args()
    child(x.role,x.mode) if x.action=='child' else bench(x.core,x.rounds)
