"""Exercise standard witnessed subtree issuance on genuine semantic CARRY-backed roots and a full signed Go replay."""

import argparse
from base64 import b64encode
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from struct import pack
import subprocess
from time import perf_counter

import binary_historical_control as binary
from check_source_extension import pinned
from check_shared_window_service import open128
import checkpoint_manifest as manifests
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import fork_checkpoint as carry
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR
import shared_window_genesis as replay
from witness_subtree_deadlines import OnlinePublisher,consistency_size,path_size,plan


FORMATS='v0.1.2-0.20261027211732-55fe9bf0fa53'
TORCHWOOD='v0.10.1-0.20261024135344-1c05157b1fd2'


def compile_sdk(folder):
    where=folder/'sdk';where.mkdir(exist_ok=True,parents=True)
    cache=Path.home()/'go/pkg/mod'
    go=cache/'golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    require(go.is_file(),'the checked Go toolchain is missing')
    (where/'go.mod').write_text('module witnessed-native\ngo 1.27.0\nrequire (\n'+
        f'filippo.io/torchwood {TORCHWOOD}\ngithub.com/transparency-dev/formats {FORMATS}\ngolang.org/x/mod v0.43.0\ngolang.org/x/sync v0.25.0\n)\n')
    for f in Path(__file__).with_name('witness_subtree_sdk').glob('*.go'):shutil.copyfile(f,where/f.name)
    fn=(folder/'witness-sdk').resolve()
    env=dict(os.environ,GOTOOLCHAIN='local',GOPROXY='off')
    subprocess.run([go,'build','-mod=mod','-trimpath','-o',fn,'.'],env=env,cwd=where,check=True)
    return fn


def issue_body(scope,i,state,vm):
    body=b'BIissue1'+scope+pack('>Q',i)+state.encode()+vm
    return body


def original_semantics(case,root):
    n=464 if case=='sabre' else 144
    s=build_case(case,n,root=root);sources=[open128(case,temporary=root)]
    if case=='sabre':sources.append(build_case(case,256,root=root))
    sources.append(s);p=s.trust.rules();events=[]
    for v in s.ordinary.states[1:]:
        data=issue_body(p.scope,v.index,v.state,v.vm)
        require(TreeHash.leaf(data)==binary.record(p,v.index,v.state,v.vm),'different original BI encoding');events.append(data)
    snapshots=[(k.sources['ordinary'][1].index,k.sources['ordinary'][1].history) for k in sources]
    return events,snapshots,dict(kind='stock original stateful BI + signed raw',official_signed_size=s.sources['ordinary'][2],
        true_registered_raw_cuts=[v.state.size for v in s.ordinary.states],actual_source_issuers=[sha256(x.receipts['ordinary'].read_bytes()).hexdigest() for x in sources],
        raw_records=n,original_history_root=snapshots[-1][1].hex(),policy=s.trust.policy.hex())


def full_replay(root,*,per_record=False):
    src=root/'go-scaled-direct-2026-11-22';old=open128('go',temporary=root)
    p=old.trust.rules()
    expected=[State.decode(v) for v in caps.decode((src/'views.cbor').read_bytes())]
    require(len(expected)==len(CALENDAR)+1 and tuple(x.size for x in expected[1:])==tuple(CALENDAR),'wrong replay calendar')
    qs=[[i,v.size,v.raw,b'not-present-shape-probe',0,0,False,v.mapping] for i,v in enumerate(expected)]
    retained={};seen={};started=perf_counter()
    _,work=replay.read(old.trust,'ordinary',CALENDAR,qs,(src/'installed.wire').read_bytes(),old.reader,old.wasm,old.notes,
                       retained_records=retained,observed_views=seen,transport_batch=256)
    elapsed=perf_counter()-started
    require(all(State(*seen[i])==v for i,v in enumerate(expected)) and all(expected[i]==v for i,v in enumerate(old.views['ordinary'])),
            'different original protected BI states')
    rows=retained['rows'];labels=[[] for _ in rows]
    for key,ps in retained['positions'].items():
        for i in ps:labels[i].append(key)
    events=[];before=0;chain=carry.EMPTY_CHAIN;tree=Directory(TreeHash,True);snapshots=[]
    for i,(v,end) in enumerate(zip(expected[1:],CALENDAR,strict=True),1):
        m,_=manifests.make(old.trust.policy,before,rows[before:end],labels[before:end]);chain=carry.append(chain,m.statement())
        data=issue_body(p.scope,i,v,chain);events.append(data);tree.append_leaf(TreeHash.leaf(data));snapshots.append((i,tree.at(i).root));before=end
        if i<len(old.ordinary.states):
            require((v,chain,tree.at(i).root)==(old.ordinary.states[i].state,old.ordinary.states[i].vm,old.ordinary.states[i].history),
                    'different previously authenticated native issuance')
    role=dict(kind='signed full raw and exact persistent original WASM replay',raw_records=len(rows),
        experimental_native_issuances=len(events),prior_registered_issuances=len(old.ordinary.states)-1,
        actual_source_issuer_sha256=sha256(old.receipts['ordinary'].read_bytes()).hexdigest(),original_history_root=snapshots[-1][1].hex(),
        official_signed_size=work['external_signed_size'],wasm_seconds=elapsed,policy=old.trust.policy.hex(),incidences=work['key_occurrences'])
    if per_record:
        # This opt-in history has one record per genuine raw row. The 270 actual experimental
        # native rows and their three registered prefix pins were already cross-checked above.
        # No published 49,152-epoch original BI receipt exists for this different calendar.
        scope=sha256(b'WSevents1'+p.scope+old.trust.raw_image+old.trust.policy).digest()
        canonical=[]
        for i,(record,names) in enumerate(zip(rows,labels,strict=True)):
            keys=sorted(set(names))
            canonical.append(b'WSevent1'+scope+pack('>Q',i)+TreeHash.leaf(record)+pack('>I',len(keys))+
                             b''.join(pack('>I',len(name))+name for name in keys))
        role['record_semantics']='new fixed per-raw-row source containing the approved WASM output names and original raw leaf'
        return canonical,[bool(k) for k in labels],role
    return events,snapshots,role


def execute(sdk,folder,params,priv,pub,events,roots,schedule):
    folder.mkdir(exist_ok=True,parents=True)
    def b64(v):return b64encode(v).decode()
    data=dict(origin=params,heads=[dict(time=t,size=n,root=b64(h)) for t,n,h in roots])
    demands=dict(leaves=[b64(v) for v in events],seals=[asdict(v) for v in schedule.seals])
    ref=folder/'authorized.json';job=folder/'work.json'
    ref.write_text(json.dumps(data));job.write_text(json.dumps(demands))
    def call(args,ok=True):
        result=subprocess.run([sdk,*args],capture_output=True)
        require((result.returncode==0)==ok, 'unexpected standard SDK result: '+result.stderr.decode()[:300])
        return result.stdout
    raw=json.loads(call(['issue',pub,ref,priv,job,folder]));idx=raw['Selected']
    require(raw['Extra']==len(schedule.seals) and raw['SignatureBytes']==2420*len(schedule.seals)
            and raw['ConsistencyHashes']==sum(consistency_size(s.start,s.end,s.reference) for s in schedule.seals)
            and raw['PointHashes']==sum(path_size(s.start,s.end,s.critical) for s in schedule.seals),'different Go/Python subtree geometry')
    if idx>=0:
        wire=folder/'selected.leaf'
        require(wire.read_bytes()==events[idx],'wrong authenticated real application row')
        # Receiver obtains its trusted reference and public key out-of-band. A signature-only receiver needs just the origin.
        zero=folder/'only-origin.json';zero.write_text(json.dumps(dict(origin=params,heads=[])))
        for mode,anchors,name in [('check-root',ref,'root.point'),('check-sign',zero,'signed.point')]:
            file=folder/name;call([mode,pub,anchors,str(idx),wire,file])
            proof=file.read_bytes();bad=folder/'corrupted.proof';bad.write_bytes(proof[:-1]+bytes([proof[-1]^1]))
            call([mode,pub,anchors,str(idx),wire,bad],False)
            body=folder/'corrupted.leaf';body.write_bytes(wire.read_bytes()+b'x')
            call([mode,pub,anchors,str(idx),body,file],False)
            call([mode,pub,anchors,str(idx+1),wire,file],False)
        wrong=folder/'unlicensed.json';bad=json.loads(ref.read_text());bad['heads'][-1]['root']=b64(bytes(32));wrong.write_text(json.dumps(bad))
        call(['issue',pub,wrong,priv,job,folder],False)
    return raw


def run(case,out,root):
    sdk=out/'witness-sdk';require(sdk.exists(),'build the pinned witness SDK first')
    events,roots,role=(full_replay(root) if case=='go49152' else original_semantics(case,root))
    size=len(events);tree=Directory(TreeHash,True)
    for row in events:tree.append_leaf(TreeHash.leaf(row))
    require(all(tree.at(n).root==h for n,h in roots),'historical Merkle rows do not open source-licensed roots')
    # Clock units below are declared raw-record arrivals, not measured historical witness timestamps.
    clock=CALENDAR if case=='go49152' else role['true_registered_raw_cuts'][1:]
    origin='research.invalid/'+case+'/native-bi/'+role['policy'][:16]
    folder=out/case;folder.mkdir(exist_ok=True,parents=True)
    pub,priv=folder/'keys.public',folder/'keys.private'
    if not pub.exists() or not priv.exists():
        subprocess.run([sdk,'keys',origin,folder],check=True)
    configs={}
    for stride in ((1,4,16) if case=='go49152' else (1,)):
        refs=[(clock[n-1],n,h) for j,(n,h) in enumerate(roots,1) if j%stride==0 or n==size]
        heads=[(t,n) for t,n,_ in refs];deadline={}
        nextref=0
        for i in range(size):
            while i>=refs[nextref][1]:nextref+=1
            # Reference-relative slack helps expose the counts attainable *after* original semantics are certified.
            deadline[i]=refs[nextref][0]+(16*(1+i%5) if case=='go49152' else (i%3))
        scores={}
        for h in sorted({0,1,2,3,4,6,8,size.bit_length()}):
            schedule=plan(heads,deadline,h);stream=OnlinePublisher(h);a=0
            for t,n in heads:
                stream.observe(t,n,{i:deadline[i] for i in range(a,n)},free=True);a=n
            stream.tick(max(max(deadline.values()),heads[-1][0]))
            assert schedule.seals==stream.seals
            scores[h]=dict(extra=len(schedule.seals),mandatory=len(heads),saved_additional=len(schedule.retained()),free=len(schedule.free),
                           total=len(heads)+len(schedule.seals),native_reference_hashes=sum(consistency_size(v.start,v.end,v.reference) for v in schedule.seals))
            if h in ((2,4) if case=='go49152' else (0,1)) and schedule.seals:
                dest=folder/f'r{stride}-h{h}'
                scores[h]['checked_native']=execute(sdk,dest,origin,priv,pub,events,refs,schedule)
        configs[stride]=scores
    return dict(case=case,authority=role,issuer_rows=size,clock='experimental raw record arrivals; subtrees attest no publication time',
                signed_with='separate locally generated ML-DSA-44 witness and operator keys',fixed_reference_cases=configs)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre','go49152'),nargs='?')
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--out',type=Path,default=Path('tmp/witnessed-semantic-subtrees-2026-11-22'))
    p.add_argument('--build',action='store_true');a=p.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    if a.build:print(compile_sdk(a.out))
    else:print(json.dumps(run(a.case,a.out,a.root),sort_keys=True))
