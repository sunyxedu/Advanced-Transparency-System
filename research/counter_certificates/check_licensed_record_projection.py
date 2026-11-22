"""Compare strict cold and prior-verified source modes on exactly the same sparse and exhaustive historical questions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_extended_source_queries import native
from check_run_large_queries import distinct_routes
from check_shared_native_histories import querysets
from check_shared_window_genesis import config
import external_prefix_caps as caps
import licensed_projection_receiver as rx
import licensed_record_projection as selective
import request_issuance_delta as side
from original_extension_indexes import build_case
import shared_native_histories as full
import shared_window_codec as codec
import shared_window_genesis_head as signature
from shared_window_service import pack_questions


ROOT=Path('tmp/licensed-record-projection-2026-11-22')


def isolated(action,case,kind,body,*,request=None,retained=None):
    store,_,_,wasm,reader,notes=config(case);base=store.parent
    files=[store/'trust',base/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id'),
           Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'),wasm,reader,notes]
    with TemporaryDirectory() as scratch:
        for f in files:
            dst=Path(scratch)/f;dst.parent.mkdir(parents=True,exist_ok=True);dst.symlink_to(f.resolve())
        cmd=[sys.executable,Path(__file__).with_name('licensed_projection_receiver.py').resolve(),action,case,kind,body.resolve()]
        if request:cmd.extend(['--request',request.resolve()])
        if retained:cmd.extend(['--installed',retained.resolve()])
        return subprocess.run(cmd,cwd=scratch,capture_output=True)


def test_negative(case,kind,query,setup,cache,packet,out):
    import copy
    from shared_window_service import read_questions
    obj=rx.decode(packet.read_bytes());q=read_questions(codec.decode(query.read_bytes()));tests=[]
    idx=next(i for i,v in enumerate(q) if v[0]>0 and v[0]<max(x[0] for x in q))
    for field,label in ((2,'raw'),(-1,'auxiliary')):
        edited=copy.deepcopy(q);axis=1 if field==2 else 0
        for r in edited:
            if r[axis]==q[idx][axis]:r[field]=bytes([r[field][0]^1])+r[field][1:]
        tmp=out/('wrong-'+label);tmp.write_bytes(codec.encode(pack_questions(edited))[0])
        result=isolated('read',case,kind,packet,request=tmp)
        assert result.returncode!=0,label;tests.append([label,result.stderr.decode().splitlines()[-1]])
    if obj[0]==b'LPbatch1':
        for f,label in ((8,'raw-frontier'),(7,'withheld-hash'),(11,'native-group'),(5,'body-tape')):
            present=obj[4][f]
            if not present:continue
            other=copy.deepcopy(obj);other[4][f]=present[:-1]+bytes((present[-1]^1,))
            tmp=out/('wrong-'+label);tmp.write_bytes(codec.encode(other)[0])
            result=isolated('read',case,kind,tmp,request=query);assert result.returncode!=0,label
            tests.append([label,result.stderr.decode().splitlines()[-1]])
    # A transport from the trusted-cache profile cannot be accepted in a fresh receiver.
    other=copy.deepcopy(obj);other[2]=other[3]=b''
    tmp=out/'unestablished-issuer';tmp.write_bytes(codec.encode(other)[0])
    result=isolated('read',case,kind,tmp,request=query);assert result.returncode!=0
    tests.append(['no-prior-issuer',result.stderr.decode().splitlines()[-1]])
    result=isolated('read',case,kind,packet,request=query)
    assert result.returncode==0
    if obj[0]==b'LPbatch1' and obj[4][10][2]:
        from compact_snapshot_hash import get_points,put_points
        from monotone_graph import Reader
        v=copy.deepcopy(obj);delta=v[4][10];limit=v[4][1][-1]
        r=Reader(delta[1]);active=list(get_points(r,limit,limit));r.done()
        active.pop();delta[2].pop()
        delta[1]=put_points(active) if active else b''
        tmp=out/'wrong-valid-mapper-correction';tmp.write_bytes(codec.encode(v)[0])
        bad=isolated('read',case,kind,tmp,request=query);assert bad.returncode!=0
        tests.append(['dropped-real-mapper-correction',bad.stderr.decode().splitlines()[-1]])
    return tests


def run(case,n,kind,cohorts,exhaust):
    s=build_case(case,n);area=ROOT/(case+str(n))/kind;area.mkdir(parents=True,exist_ok=True)
    actual=s.receipts[kind].read_bytes();carry=(Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(s.views[kind])-1)/'source.receipt').read_bytes()
    dig=signature.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    setup_sw,setup_br=rx.formats([b'LPahead1',actual,dig]);setup=area/'install.wire';setup.write_bytes(min((setup_sw,setup_br),key=len))
    installed=isolated('install',case,kind,setup);assert installed.returncode==0,installed.stderr[-800:]
    cache=area/'trusted-housekeeping';cache.write_bytes(installed.stdout)
    note=json.loads((area/'checked.json').read_text()) if (area/'checked.json').exists() else {}
    for label,(oq,gold) in querysets(s,case,n).items():
        if label not in cohorts:continue
        q=oq if kind=='ordinary' else [[*r[:7],s.views[kind][r[0]].root] for r in oq]
        loc=area/label;loc.mkdir(exist_ok=True);req=loc/'request';req.write_bytes(codec.encode(pack_questions(q))[0]);truth=caps.encode(gold)
        with distinct_routes():
            source=selective.Workload(s,q);h=len(source.ends);masks=list(range(1<<h)) if exhaust else list(dict.fromkeys(
                [0,(1<<h)-1,1<<(h-1),1,(1<<h)-2,*[sum(1<<i for i in range(h) if i%2==z) for z in (0,1)]]))
            candidates=[];score_log=[]
            for mask in masks:
                chosen={i+1 for i in range(h) if mask>>i&1}
                p,meta=source.packet(chosen,source.output,layout=2)
                raw=len(caps.encode(p));sw=len(codec.encode(p)[0])
                score_log.append(dict(mask=mask,warm=sw,literal=raw,**meta))
                candidates.append((sw,mask,p))
            candidates.sort(key=lambda v:(v[0],v[1]));best=list(candidates[:3])
            best.extend(v for v in candidates if v[1] in (0,(1<<h)-1) and v not in best)
            arms=[('project-'+str(mask),b'LPbatch1',p,source.evidence) for _,mask,p in best]
            if kind=='ordinary':
                ordinary=native(s,'ordinary',q)[3]
                arms.append(('original-dir',b'LPnative',ordinary,dig))
                arms.append(('original-dir-side',b'LPknownD',side.packet(b'LPknownD',ordinary,h,q,encode=True),dig))
                for mode in ['per-key','common']:
                    p,_=full.build(s,q,mode,all_positions=full.key_positions(s.labels))
                    arms.append(('native-full-'+mode,b'LPfull01',p,dig))
                    smaller=side.packet(b'LPknownH',p,h,q,encode=True)
                    assert side.packet(b'LPknownH',smaller,h,q,encode=False)==p
                    arms.append(('native-full-side-'+mode,b'LPknownH',smaller,dig))
        out={}
        for method,tag,p,signal in arms:
            sources=[(kind+'-fresh',kind,actual,signal,None),(kind+'-installed',kind,b'',b'',cache)]
            if tag==b'LPbatch1':sources.append(('carry-fresh','carry',carry,signal,None))
            for claim,authority,certificate,head,local in sources:
                obj=[tag,authority,certificate,head,p];sw,br=rx.formats(obj)
                md=dict(standard=len(sw),brotli11=len(br),bytes=min(len(sw),len(br)),warm_package_bytes=len(codec.encode(p)[0]))
                for fmt,blob in [('sw',sw),('br',br)]:
                    path=loc/(method+'-'+claim+'.'+fmt);path.write_bytes(blob)
                out[method+'/'+claim]=md
        # Detach winning representatives for each role/family. Both lossless codecs are independently decoded.
        groups={}
        for key,v in out.items():
            method,claim=key.split('/');family='project' if method.startswith('project') else 'native-full' if method.startswith('native-full') else 'original-dir' if method.startswith('original-dir') else method
            for label2 in [(family,claim),('all',claim)]:
                if label2 not in groups or v['bytes']<out[groups[label2]]['bytes']:groups[label2]=key
        verified={}
        for key in sorted(set(groups.values())):
            method,claim=key.split('/');retained=cache if claim.endswith('-installed') else None
            for fmt in ('sw','br'):
                filename=loc/(method+'-'+claim+'.'+fmt)
                result=isolated('read',case,kind,filename,request=req,retained=retained)
                assert result.returncode==0,(key,result.stderr[-900:])
                assert result.stdout==truth,key
                verified[key+'/'+fmt]=sha256(filename.read_bytes()).hexdigest()
        a=groups['project',kind+'-fresh'];fn=loc/(a.replace('/','-')+'.sw')
        negative=test_negative(case,kind,req,setup,cache,fn,loc) if label=='sparse' else []
        rec=dict(requests=len(q),distinct_raw_outputs=len(source.output),original_records=n,held_issuer_sizes=source.ends,
            source_install_standard=len(setup_sw),source_install_brotli=len(setup_br),retained_bytes=len(installed.stdout),
            stock_native_receipt_bytes=len(actual),stock_carry_receipt_bytes=len(carry),source_setup_sha=sha256(setup.read_bytes()).hexdigest(),
            original_answer_sha256=sha256(truth).hexdigest(),explored=score_log,transports=out,
            winners={'/'.join(key):v for key,v in groups.items()},detached=verified,adversarial=negative)
        note[label]=rec;(area/'checked.json').write_text(json.dumps(note,indent=2)+'\n')
        print(case,n,kind,label,len(q),len(source.output),'masks',len(masks),'best',[(k,v,out[v]['bytes']) for k,v in groups.items()],flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('case');cli.add_argument('n',type=int)
    cli.add_argument('--kind',default='ordinary',choices=['ordinary','grouped']);cli.add_argument('--cohorts',nargs='+',default=['sparse','all'])
    cli.add_argument('--exhaustive',action='store_true');v=cli.parse_args();run(v.case,v.n,v.kind,v.cohorts,v.exhaustive)
