"""Exercise exact-stitch and rejected-reset protocols on the two original policies and two separating transducers."""

import argparse
from base64 import b64decode,b64encode
from hashlib import sha256
import json
from pathlib import Path
import os
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from check_shared_window_genesis import config
from check_signed_projection import load
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR
from shared_window_genesis import BinaryIndex
import shared_window_genesis_head as signed
import shared_window_codec as codec
from wasm_state_profile import audit, compile_host


IMMUTABLE=r'''(module {importer}
  (memory (export "memory") 66 66)
  (data (i32.const 4259840) "\01\00\00\00\01\00\00\00\01\00\00\00A")
  (data (i32.const 4259872) "\01\00\00\00\01\00\00\00\01\00\00\00B")
  (func (export "input_buffer") (result i32) i32.const 65536)
  (func (export "map_bundle") (param $ptr i32) (param $len i32) (result i64)
    {effect}
    (i64.or (i64.shl (i64.extend_i32_u (select (i32.const 4259872) (i32.const 4259840)
                    (i32.and (i32.load8_u offset=12 (local.get $ptr)) (i32.const 1)))) (i64.const 32)) (i64.const 13))))'''


def prepare(out):
    out.mkdir(parents=True,exist_ok=True);tool=compile_host(out)
    for case in ('sabre','go','counter','immutable','fd-guard'):
        folder=out/case;folder.mkdir(exist_ok=True)
        if case in ('sabre','go'):
            store,trust,_,wasm,_,go=config(case)
            corpus=Path('tmp/checkpoint-boundaries-2026-11-19')/('sabre128.json' if case=='sabre' else 'go49152.json')
            doc=json.loads(corpus.read_bytes());raw=[b64decode(v,validate=True) for v in doc['Texts']]
            tree=Directory(TreeHash,True)
            for row in raw:tree.append_leaf(TreeHash.leaf(row))
            attachment=signed.prove(trust.origin,load(store,'signed-head'),tree,len(raw),go)
            n,*_=signed.read(trust.origin,tree.at(len(raw)),attachment,go)
            (folder/'external-proof').write_bytes(caps.encode(attachment));require(n>len(raw),'different original public head')
            shutil.copyfile(wasm,folder/'original.wasm');pin=trust.policy.hex()
        else:
            raw=[bytes((i%11,9,100,0)) for i in range(32 if case!='counter' else 35)]
            wat=folder/'source.wat'
            if case=='counter':shutil.copyfile(Path(__file__).with_name('ct_semantic_vm')/'policy_runtime/tests/counter.wat',wat)
            else:
                wat.write_text(IMMUTABLE.format(importer='(import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))' if case=='fd-guard' else '',
                                                effect='(drop (call $close (i32.const 1)))' if case=='fd-guard' else ''))
            subprocess.run(['wat2wasm',wat,'-o',folder/'original.wasm'],check=True)
            pin=sha256((folder/'original.wasm').read_bytes()).hexdigest()
        audit(folder/'original.wasm',folder,pin)
        (folder/'rows.json').write_text(json.dumps([b64encode(v).decode() for v in raw],separators=(',',':')))
    (out/'boundary-host.json').write_text(json.dumps(tool,indent=2)+'\n');return tool


def call(out,case,mode,k,*,directory=None,fail=False,executable=None,module=None):
    folder=out/case;dst=directory or folder
    res=subprocess.run([executable or out/'reader','-dir',dst,'-module',module or folder/'original.wasm','-mode',mode,'-workers',str(k)],capture_output=True)
    if fail:
        require(res.returncode!=0,'accepted invalid or uncovered native state replay')
        return (res.stderr+res.stdout).decode(errors='replace')[:1500]
    if res.returncode:raise RuntimeError((res.stderr+res.stdout).decode(errors='replace')[:2000])
    return res.stdout.decode()


def capture(out,case):
    if case=='fd-guard':
        why=call(out,case,'emit',1,fail=True);require('uncovered host effect during mapper' in why,'host guard was not triggered')
        from check_ct_certified_service import policy
        folder=out/case;wasm=folder/'original.wasm'
        rows=[b64decode(v,validate=True) for v in json.loads((folder/'rows.json').read_bytes())]
        with policy(config('go')[4],wasm,sha256(wasm.read_bytes()).digest()) as standard:
            labels=standard(rows)
        require(labels==[(b'B' if r[0]%2 else b'A',) for r in rows],'incorrect original serial fallback')
        (out/case/'rejected.txt').write_text(why)
        (out/case/'fallback.json').write_text(json.dumps(dict(accepted_original_serial_rows=len(rows),checked_guard=True))+'\n')
        return {'guarded':True,'original_fallback':len(rows)}
    call(out,case,'emit',4)
    folder=out/case;g=json.loads((folder/'generated.json').read_bytes());orig=json.loads((folder/'original.json').read_bytes())
    require(g['labels']==orig['labels'],'observer exports changed original program output')
    return g


def damage(out,case):
    folder=out/case;rows=json.loads((folder/'rows.json').read_bytes());cut=len(rows)//2
    with TemporaryDirectory(dir=out) as x:
        tmp=Path(x)
        for name in ('inspection.wasm','profile.json','rows.json'):(tmp/name).symlink_to((folder/name).resolve())
        origin=(folder/f'seam-{cut}').read_bytes();target=bytearray(origin)
        # Canonical sparse checkpoint with a modified module memory byte in the last physical 256-byte block.
        length,ptr,ng=struct.unpack('>III',origin[8:20]);start=20+8*ng;last=length//256-1
        at=start
        while at<len(target) and int.from_bytes(target[at:at+4],'big')<last:at+=260
        if at==len(target):target.extend(last.to_bytes(4,'big')+bytes(255)+b'\x01')
        else:target[at+259]^=1
        (tmp/f'seam-{cut}').write_bytes(target)
        why=call(out,case,'verify',2,directory=tmp,fail=True)
        require('unbound physical Wasm state' in why,'tampered checkpoint was not rejected at the actual state seam')
    return True


def checked_roots(case,folder,labels):
    store,trust,old,_,_,go=config(case)
    rows=[b64decode(v,validate=True) for v in json.loads((folder/'rows.json').read_bytes())]
    tree=Directory(TreeHash,True);leaves=[]
    for row in rows:leaves.append(TreeHash.leaf(row));tree.append_leaf(leaves[-1])
    n,*_=signed.read(trust.origin,tree.at(len(rows)),caps.decode((folder/'external-proof').read_bytes()),go)
    if case=='go':
        known=[State.decode(v) for v in caps.decode(Path('tmp/go-scaled-direct-2026-11-22/views.cbor').read_bytes())];calendar=CALENDAR
    else:
        prior=store/'final-control/ordinary.receipt';image=(store.parent/'final-binary_issuances.id').read_text().strip()
        native=binary.verify_source(trust,image,[prior],Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'),load(store,'signed-head'),go)
        known=[binary.at(native,*v) for v in load(store/'ordinary','views')];calendar=old
    index=BinaryIndex();positions={};keys=set();base=0;seen=0
    def sequential(chunk):
        nonlocal seen
        got=labels[seen:seen+len(chunk)];seen+=len(chunk);return got
    for i,end in enumerate(calendar,1):
        index.frame(base,end,rows,leaves,sequential,keys,positions,transport_batch=256)
        require(index.root==known[i].mapping and tree.at(end).root==known[i].raw,'replayed a different original native BI release')
        base=end
    require(seen==len(rows),'incomplete semantic state replay')
    return dict(signed_external_size=n,verified_physical_prior_release_sizes=[0,*old],other_recomputed_views=len(calendar)-len(old),
                all_checked_views=len(calendar)+1,associations=sum(map(len,labels)),trace_end=index.root.hex())


def evaluate(out,case):
    folder=out/case;g=json.loads((folder/'generated.json').read_bytes());truth=json.loads((folder/'original-labels.json').read_bytes())
    res={}
    for k in (1,2,4,8):
        call(out,case,'verify',k);data=json.loads((folder/f'verify-{k}.json').read_bytes())
        checked=json.loads((folder/f'verify-labels-{k}.json').read_bytes());require(checked==truth and data['labels']==g['labels'] and data['seams_valid'],
                'different exact-stitch semantic answer')
        rawbytes=(folder/'rows.json').read_bytes();raw=[b64decode(v,validate=True) for v in json.loads(rawbytes)]
        boundaries=[len(raw)*i//k for i in range(1,k)]
        patches=[(folder/f'seam-{p}').read_bytes() for p in boundaries]
        source=caps.decode((folder/'external-proof').read_bytes()) if (folder/'external-proof').exists() else []
        # Raw, signature and advice in one genuine compressed record packet, allowing ordinary compression across fields.
        packet,tariffs=codec.encode([b'WSseam01',source,raw,patches])
        require(codec.decode(packet)==[b'WSseam01',source,raw,patches],'different received checkpoint data')
        (folder/f'verified-{k}.wire').write_bytes(packet)
        res[k]=dict(**data,compressed_session_bytes=len(packet),transport=tariffs,compressed_advice_alone=len(codec.encode(patches)[0]))
    call(out,case,'dry',4);naive=json.loads((folder/'dry-4.json').read_bytes())
    if case=='immutable':call(out,case,'reset',4)
    elif case in ('counter','go','sabre'):
        require(naive['state_mismatches'],'expected a nontrivial strict physical reset');why=call(out,case,'reset',4,fail=True)
        require('unbound physical Wasm state' in why,'silently accepted a failed pure reset')
    if case=='counter':require(naive['labels']!=g['labels'],'stateful original did not separate naive restart semantics')
    if case=='immutable':require(naive['labels']==g['labels'] and naive['seams_valid'],'bounded immutable transducer failed')
    results=dict(case=case,original=g,checked=res,unverified_restarts_output_match=naive['labels']==g['labels'],
                 unverified_restarts_physically_match=naive['seams_valid'],tampered_hidden_state_rejected=damage(out,case))
    if case in ('sabre','go'):
        labels=[[k.encode() for k in names] for names in checked];results['matched_service']=checked_roots(case,folder,labels)
    (folder/'boundary-result.json').write_text(json.dumps(results,indent=2)+'\n');return results


def static_controls(out):
    failures=[]
    cases={'mutable-function-table':'(table 1 funcref) (func i32.const 0 ref.null func table.set 0)',
           'unsupported-external-global':'(import "unresolved" "g" (global i32))',
           'uncovered-data-liveness':'(data $x "a") (func data.drop $x)'}
    with TemporaryDirectory(dir=out) as temp:
        folder=Path(temp);wat=folder/'check.wat';wasm=folder/'check.wasm'
        for tag,extra in cases.items():
            wat.write_text('(module '+extra+' (memory (export "memory") 1) (func (export "f")))')
            subprocess.run(['wat2wasm',wat,'-o',wasm],check=True)
            try:audit(wasm,folder,sha256(wasm.read_bytes()).hexdigest())
            except ValueError as e:failures.append((tag,str(e)))
            else:raise AssertionError('accepted '+tag)
    (out/'static-controls.json').write_text(json.dumps(failures,indent=2)+'\n');return failures


def bench(out,case):
    path=out/case
    allowed=sorted(os.sched_getaffinity(0));cpu=set(range(8,16)) if set(range(8,16))<=set(allowed) else set(allowed[:8])
    result=subprocess.run([out/'reader','-dir',path,'-module',path/'original.wasm','-mode','bench','-workers','8'],
                          preexec_fn=lambda:os.sched_setaffinity(0,cpu),capture_output=True)
    require(result.returncode==0,'controlled source benchmark failed')
    times=json.loads((path/'bench.json').read_bytes())
    require(len(times['runs'])==15 and times['labels']==json.loads((path/'original.json').read_bytes())['labels'],
            'different benchmarked source output')
    return {'cpus':sorted(cpu),'runs':15}


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('phase',choices=('prepare','capture','evaluate','static','bench'));cli.add_argument('out',type=Path)
    cli.add_argument('--case',choices=('go','sabre','counter','immutable','fd-guard'));a=cli.parse_args();out=a.out.resolve()
    if a.phase=='prepare':print(prepare(out))
    elif a.phase=='static':print(static_controls(out))
    elif a.phase=='bench':print(bench(out,a.case))
    elif a.phase=='capture':print(capture(out,a.case)['labels'] if a.case!='fd-guard' else capture(out,a.case))
    else:
        s=evaluate(out,a.case);print(a.case,[(k,v['seconds'],v['compressed_session_bytes']) for k,v in s['checked'].items()],s['unverified_restarts_output_match'])
