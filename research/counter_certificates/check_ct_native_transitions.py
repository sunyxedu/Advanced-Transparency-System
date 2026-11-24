"""Replay complete count-free and counted native map updates against signed Sabre and Argon CT prefixes."""

from base64 import b64decode,b64encode
from bisect import bisect_left
from collections import defaultdict
import json
import os
from pathlib import Path
from shutil import copyfile,which
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import inputs
from check_shared_window_genesis import config
from check_vindex_batch_map import AREA as MAP_AREA
from check_vindex_external_audit import AREA as ARCHIVE
from check_vindex_numeric_windows import build
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from length_hidden_append import make as shape_proof
from native_transition_columns import column_session
from native_transition_transport import COUNT,KEY,MAPS,Public,encode_session,read_session_file
from optimal_posting_guards import make as guard_proof
from packed_digit_runs import require
from posting_append_controls import count_proof,position_proofs
from rank_page_cover import Directory
from universal_posting_append import make as reusable
from vindex_batch_map import prove
from vindex_cold_windows import raw_signature
from vindex_external_audit import ExternalAudit
from vindex_history import leaf
from vindex_numeric_windows import numeric_endpoint


AREA=Path('tmp/ct-native-transition-2026-11-24')
KINDS=('count','gap','ef','control','shape','mix','ucount','ushape','ubase','umix')


def binaries():
    work=AREA/'build'
    native=build(work)
    project=work/'offline'
    project.mkdir(exist_ok=True)
    copyfile(Path(__file__).with_name('vindex_multipage_reverify.go.in'),project/'main.go')
    cached=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    verifier=(AREA/'signed-scopes').resolve()
    run([cached if cached.exists() else which('go'),'build','-mod=mod','-p','3','-o',verifier,'./offline'],cwd=work,check=True)
    return native


def calendar(case):
    return tuple(SAMPLES[case]*i//8 for i in range(1,9))


def ranges(ps,tree,cuts):
    a=0
    for j,t in enumerate(cuts):
        b=bisect_left(ps,t)
        if a!=b:
            cut=tree.at(a)
            if a:
                s=cuts[j-1]
                count=count_proof(cut,ps)
                gap,ef=position_proofs(cut,ps,0,s)
                shape=shape_proof(cut,ps,b-a)
                gc=guard_proof(cut,ps,b-a,counted=True)
                nc=guard_proof(cut,ps,b-a,counted=True,ordinal_start=0)
                uc=reusable(cut,ps,b-a,counted=True)
                us=reusable(cut,ps,b-a)
                control=min((count,gap,ef,gc,nc),key=len)
                base=min((control,uc),key=len)
                gm=guard_proof(cut,ps,b-a)
                nm=guard_proof(cut,ps,b-a,ordinal_start=0)
                mix=min((control,shape,gm,nm),key=len)
                options=(count,gap,ef,control,shape,mix,uc,us,base,min((base,mix,us),key=len))
            else:
                options=(b'',)*len(KINDS)
            yield j,cut.root if a else None,tree.at(b).root,options
        a=b


def generate(case):
    where=AREA/case
    where.mkdir(parents=True,exist_ok=True)
    native=binaries()
    n=SAMPLES[case]
    cuts=calendar(case)
    source=ARCHIVE/(case+str(n))
    rows,labels,_,sample,trust,_=inputs(case,n)
    history=defaultdict(list)
    for p,ks in enumerate(labels):
        for k in set(ks):
            history[k].append(p)
    stages=[defaultdict(list) for _ in cuts]
    changes=[[] for _ in cuts]
    for name,ps in sorted(history.items()):
        tree=Directory(TreeHash,True)
        for p in ps:
            tree.append_leaf(leaf(p))
        for j,old,new,options in ranges(ps,tree,cuts):
            changes[j].append((name,old,new))
            for kind,packet in zip(KINDS,options,strict=True):
                stages[j][kind].append(packet)
    dates=[0,*json.loads((source/'calendar').read_bytes())]
    pinned={r['End']:r for r in map(json.loads,(source/'upstream.jsonl').read_text().splitlines()) if r['End'] in cuts}
    db=ExternalAudit(source/'dated',existing=True)
    manifests=[]
    choices=[]
    try:
        for j,t in enumerate(cuts):
            s=cuts[j-1] if j else 0
            now=dates.index(t)
            _,digest=db.root(now)
            require(pinned[t]['Map']==digest.hex() and pinned[t]['Raw']==sample.tree.at(t).root.hex(),'old native CT archive differs')
            delegate=numeric_endpoint(db,now,KEY.encode())
            require(delegate is not None and KEY.encode() not in history,'old original map lacks absence test')
            manifests.append(dict(Rows=[b64encode(v).decode() for v in rows[s:t]],
                Queries=[dict(Key=KEY,Endpoint=delegate.decode(),Windows=True)],Map=digest.hex(),Raw=pinned[t]['Raw']))
            old_epoch=dates.index(s)
            options={}
            for mode in MAPS:
                frontier=prove(db,old_epoch,changes[j],strategy=mode)
                for kind in KINDS:
                    options[kind,mode]=encode([frontier,stages[j][kind]])
            choices.append(options)
    finally:
        db.close()
    pub=where/'operator.pub'
    issuance=where/'original-issuance.cbor'
    if issuance.exists():
        key_bytes,issued=decode(issuance.read_bytes())
    else:
        with TemporaryDirectory(dir=where) as tmp:
            key_file=(Path(tmp)/'operator.pub').resolve()
            output=run([native,config('sabre')[3],tmp],input=json.dumps(dict(Origin=case,Frames=manifests)).encode(),
                       capture_output=True,check=True,env=dict(os.environ,VINDEX_TEST_OUTPUT_VKEY=str(key_file)))
            key_bytes=key_file.read_bytes()
        issued=json.loads(output.stdout)
        temporary=issuance.with_suffix('.part')
        temporary.write_bytes(encode([key_bytes,issued]))
        temporary.replace(issuance)
    pub.write_bytes(key_bytes)
    frames=[]
    for j,(t,item) in enumerate(zip(cuts,issued,strict=True)):
        s=cuts[j-1] if j else 0
        require(item['Map']==pinned[t]['Map'] and item['Raw']==pinned[t]['Raw'],'genuine CT output publication mismatch')
        frames.append((b64decode(item['Windows'][KEY]['Keys'],validate=True),rows[s:t],choices[j]))
    cap=encode(raw_signature(case,json.loads((source/'signed').read_bytes())))
    stats={}
    cols=list(zip((0,*cuts[:-1]),choices,strict=True))
    seed=[]
    for profile,kinds in [('resident',()),('count',[k for k in KINDS if k in COUNT]),('shape',KINDS)]:
        packet,info=encode_session(cap,frames,resident=profile=='resident',allowed=kinds)
        if profile!='resident':
            column,trial=column_session((where/'resident.wire').read_bytes(),cols,shapes=profile=='shape',initial=seed)
            if profile=='count':
                seed=trial['schedule']
            info=dict(info,interleaved_bytes=len(packet),column=trial,selected='interleaved')
            if len(column)<len(packet):
                packet=column
                info.update(bytes=len(column),selected='column')
        if profile=='shape':
            counted=(where/'count.wire').read_bytes()
            if len(counted)<len(packet):
                packet,info=counted,dict(stats['count'],complete_counted_fallback=True)
        (where/(profile+'.wire')).write_bytes(packet)
        stats[profile]=info
    info=dict(original_signed_size=sample.signed_size,original_bytes=sum(map(len,rows)),distinct=len(history),
              emissions=sum(map(len,history.values())),approved_mapper=trust.policy.hex(),physical=stats)
    (where/'producer.json').write_text(json.dumps(info,indent=2)+'\n')


def reader(case,packet,public):
    _,trust,_,wasm,driver,notes=config('sabre')
    params=Public(wasm.resolve(),driver.resolve(),trust.policy,notes.resolve(),(AREA/'signed-scopes').resolve(),
                  Path(public).resolve(),(MAP_AREA/'stock-map').resolve(),origin=case,retain_history=False)
    return read_session_file(Path(packet),params,calendar(case))


def verify(case):
    where=AREA/case
    report=json.loads((where/'producer.json').read_bytes())
    for profile in ('count','shape','resident'):
        now=perf_counter()
        result=run([sys.executable,__file__,'read',case,where/(profile+'.wire'),where/'operator.pub'],capture_output=True)
        require(result.returncode==0,'independent CT reader failed: '+result.stderr.decode()[-1900:])
        checked=json.loads(result.stdout)
        require(checked['external_size']==report['original_signed_size'],'incorrect CT signature scope')
        if profile!='count':
            require(checked['cuts']==report['count']['cuts'],'CT readers disagree on authenticated history')
        report[profile]=dict(checked,whole_process_seconds=perf_counter()-now)
    (where/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,report['distinct'],{p:report[p]['transport_bytes'] for p in ('count','shape','resident')},flush=True)


if __name__=='__main__':
    if sys.argv[1:2]==['read']:
        print(json.dumps(reader(*sys.argv[2:])))
    elif sys.argv[1:2]==['verify']:
        verify(sys.argv[2])
    else:
        generate(sys.argv[1])
        verify(sys.argv[1])
