"""Measure genuine stateful language handoff against signed contiguous genesis on a larger raw history with original native pins."""

import argparse
from base64 import b64encode
from bisect import bisect_left
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from check_ct_certified_service import policy
from check_extension_crossover import brotli_bytes
from check_derived_source_cut import unpack as extended_decode
from check_run_large_queries import distinct_routes
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import language_handoff_service as service
import language_source_transport as parts
from licensed_record_projection import native_endpoints
from licensed_projection_receiver import decode,formats
import manifest_window_control as prefix
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,read_questions
from source_public_sample import load


def data(case,n):
    _,trust,_,wasm,reader,notes=config(case)
    corpus=Path('tmp/checkpoint-boundaries-2026-11-19')/('sabre8192.json' if case=='sabre' else 'go49152.json')
    verifier=Path(__file__).with_name('ct_public_prefix.py').resolve() if case=='sabre' else notes
    sample=load(corpus.read_bytes(),verifier,case if case=='sabre' else None);raw=sample.rows[:n]
    labels=[];start=perf_counter()
    with policy(reader,wasm,trust.policy) as project:
        for j in range(0,n,128):labels.extend(project(raw[j:j+128]))
    assert len(labels)==n
    return raw,labels,sample.tree,perf_counter()-start


def queries(dates,views,tree,raw,labels,c):
    n=len(raw);index=defaultdict(list)
    for pos,keys in enumerate(labels):
        for k in set(keys):index[k].append(pos)
    latest={k for j in range(max(c,n-48),n) for k in labels[j]};rare=min(latest,key=lambda k:(len(index[k]),k))
    oldkeys=sorted({k for row in labels[:c] for k in row},key=lambda k:(len(index[k]),k))
    both=sorted((k for k in index if index[k][0]<c<=index[k][-1]),key=lambda k:(len(index[k]),k))
    early=next((k for k in oldkeys if index[k][-1]<c),oldkeys[0]);hybrid=both[0] if both else rare
    neg=b'unknown-authenticated-portable-source-case'
    assert neg not in index
    def at(i,p,key,lo,hi,last=False):return [i,p,tree.at(p).root,key,lo,hi,last,views[i].mapping]
    req=[at(i,v.size,neg,0,0) for i,v in enumerate(views)]
    cuts=[0,*dates]
    for i in range(1,len(views)):
        size=views[i].size;x=cuts[i-1]+(size-cuts[i-1])//2
        req.extend([at(i,x,neg,max(0,x-7),x,True),at(i,size,rare,max(0,size-16),size)])
    cap=len(dates);req.extend([at(cap,n,rare,n-48,n),at(cap,n,rare,n-48,n,True),at(cap,n,early,0,n,True),
                             at(cap,n,hybrid,0,n,True),at(cap,n,hybrid,max(0,c-8),min(c+8,n)),
                             at(cap,n,neg,0,n),at(cap,n,neg,0,n,True),at(cap,n-1,rare,n-32,n-1)])
    ans=[]
    for _,_,_,k,lo,hi,last,_ in req:
        ps=index.get(k,());a=bisect_left(ps,lo);b=bisect_left(ps,hi)
        ans.append(tuple((p,raw[p]) for p in ps[max(a,b-1) if last else a:b]))
    return req,ans


def material(case,c,n,area,partial):
    old=obtain(case,c);raw,labels,tree,secs=data(case,n)
    assert tuple(raw[:c])==tuple(old.raw) and [set(v)for v in labels[:c]]==[set(v)for v in old.labels]
    prev=[v.size for v in old.views['ordinary'][1:]]
    dates=prev+([v for v in (4096,8192) if c<v<=n] if case=='sabre' else [v for v in CALENDAR if c<v<=n])
    if dates[-1]!=n:dates.append(n)
    frame=[];digests=[TreeHash.leaf(v)for v in raw];a=0
    for b in dates:
        m,_=manifest.from_leaves(old.trust.policy,a,digests[a:b],labels[a:b]);frame.append(m);a=b
    class Ref:
        roots={v:tree.at(v).root for v in dates}
    views,end=native_endpoints('ordinary',old.trust,frame,Ref)
    assert views[:len(prev)+1]==old.views['ordinary']
    q,truth=queries(dates,views,tree,raw,labels,c);request=codec.encode(pack_questions(q))[0]
    (area/'request').write_bytes(request);gold=caps.encode([sha256(caps.encode(v)).digest() for v in truth]);(area/'gold').write_bytes(gold)
    tail=defaultdict(list)
    for j,ls in enumerate(labels[c:],c):
        for k in set(ls):tail[k].append(j)
    oq,_=service.old_queries(q,c,len(prev),old.views['ordinary'][-1],tail)
    proof=prefix.produce('ordinary',oq,frame[:len(prev)],old.raw,old.labels,old.tree,old.sources['ordinary'],dict(enumerate(old.views['ordinary'])))
    if c==128:seed=service.OLD/('hybrid-'+case+('256' if case=='sabre' else '144'))
    else:seed=service.ROOT/(case+str(c)+'-seed')
    origin=old if old.signature[1]>=n else obtain(case,464 if case=='sabre' else 144)
    sig=signed.prove(old.trust.origin,origin.signature,tree,n,old.notes)
    ctx=[b'LSraw001',(seed/'single-prefix.bin').read_bytes(),(seed/('memory.sparse' if partial else 'memory.delta')).read_bytes(),old.views['ordinary'][-1].encode(),proof,
         caps.encode(old.signature),b'',dates,2,b'',sig,'sparse' if partial else 'single']
    def choose(skip,creds=None):
        options={}
        raw_z=genesis.pack(sig,raw,None)[0] if not skip else None
        for layout in range(3):
            if skip:
                obj=list(ctx);obj[6]=creds or b'';obj[8]=layout;obj[9]=genesis.record_tape(raw[c:],layout)
                z,b=formats(obj)
            else:
                part=genesis.record_tape(raw,layout);z=raw_z
                b=b'GRB'+bytes([layout])+brotli_bytes(caps.encode([sig,part,None]),compress=True)
            options[layout]=(z,b)
        return min((w for pair in options.values()for w in pair),key=len),{str(k):[len(y)for y in v] for k,v in options.items()}
    stats={}
    for name,skip,creds in [('genesis',False,None),('language',True,None),('language-old-BI',True,old.receipts['ordinary'].read_bytes())]:
        wire,priced=choose(skip,creds);file=area/(name+'.wire');file.write_bytes(wire);stats[name]=dict(bytes=len(wire),formats=priced,sha=sha256(wire).hexdigest())
    result=dict(case=case,original_raw_count=n,seed_size=c,dates=dates,old_genuine_issuer_sizes=[0,*prev],actual_signed_size=old.sources['ordinary'][2],questions=len(q),
        raw_pins=len({z[1]for z in q}),native_pins=len({z[0]for z in q}),distinct_returned=len({p for t in truth for p,_ in t}),
        program=old.trust.raw_image.hex(),input_sha=sha256(request).hexdigest(),answer_vector=sha256(gold).hexdigest(),oracle_wasm_seconds=secs,
        truthful_source=service.chain.source_journal(old.trust.policy,n,len(dates),end.vm).hex(),canonical_native_end=end.wire().hex(),arm=stats)
    (area/'producer.json').write_text(json.dumps(result,indent=2)+'\n')
    return result


def receive(case,kind,qfile,file,dates):
    trust,program,wasm,notes=service.locations(case);q=read_questions(codec.decode(qfile.read_bytes()));data=file.read_bytes()
    import request_dictionary_transport as conditional
    if data.startswith(conditional.TAG):data=conditional.decode(data,qfile.read_bytes(),q,kind=='genesis')
    if kind in ('genesis','fetched-genesis'):
        if data.startswith(b'GRB'):data=genesis.TAG+data[3:4]+brotli_bytes(data[4:],compress=False)
        return genesis.read(trust,'ordinary',dates,q,data,config(case)[4],wasm,notes,transport_batch=256)
    obs={}
    body=parts.decode(data) if data.startswith(parts.TAG) else caps.decode(data[3:]) if data.startswith(b'CU0') else extended_decode(data) if data.startswith(b'CU1') else decode(data)
    program=module=None
    if kind=='fetched-endorsed':
        assert len(body)==4 and body[0]==b'LSload01'
        _,body,program,module=body
    ans=service.read(case,q,body,physical=kind=='native-isa',native_issuer=kind=='endorsed-issuer',
                     observe=obs,received_program=program,received_wasm=module)
    return ans,obs


def detached(case,kind,qfile,wire,dates,stats,*,core=None,peak_kib_file=None):
    store,_,_,wasm,mapper,notes=config(case);_,program,_,_=service.locations(case)
    public={store/'trust',program,program.parent/'source.id',notes,wasm,mapper,service.NATIVE,service.ROOT/'reader',service.PROFILES/case/'profile.json'}
    if kind=='native-isa':public.add(service.PHYSICAL)
    if kind in ('endorsed','endorsed-issuer','fetched-endorsed'):public.update([service.ROOT/'language_source_authority.id',store.parent/'final-binary_issuances.id'])
    if kind=='endorsed-issuer':
        import handoff_original_bi as issuer
        public.update([issuer.TOOL,issuer.ORIGINAL/'final-binary_issuances.bin'])
    if kind=='language-old-BI':public|={store.parent/'final-binary_issuances.id',Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')}
    if kind.startswith('fetched-'):public-={wasm,program}
    with TemporaryDirectory() as scratch:
        for f in public:
            target=Path(scratch)/f;target.parent.mkdir(parents=True,exist_ok=True);target.symlink_to(f.resolve())
        cmd=[sys.executable,Path(__file__).resolve(),'receive',case,kind,'--request',qfile.resolve(),'--packet',wire.resolve(),'--stats',stats.resolve(),'--dates',*map(str,dates)]
        if core is not None:cmd=['taskset','-c',str(core),*cmd]
        if peak_kib_file is not None:cmd=['/usr/bin/time','-o',str(peak_kib_file.resolve()),'-f','%M',*cmd]
        return subprocess.run(cmd,capture_output=True,cwd=scratch)


def evaluate(case,c,n,area,partial,physical):
    area.mkdir(parents=True,exist_ok=True);info=material(case,c,n,area,partial);gold=(area/'gold').read_bytes()
    reports={}
    for name in (['genesis','language','language-old-BI']+(['native-isa']if physical else [])):
        wire=area/(('language' if name=='native-isa' else name)+'.wire');stats=area/(name+'-audit.json');t=perf_counter()
        test=detached(case,name,area/'request',wire,info['dates'],stats)
        assert test.returncode==0,(name,test.stderr[-1100:]);assert test.stdout==gold,(name,'different old query records')
        val=json.loads(stats.read_bytes())
        if name!='genesis':assert val['derived_terminal']==info['truthful_source'] and val['later_original_bi']==info['canonical_native_end']
        reports[name]=dict(seconds=perf_counter()-t,cold=wire.stat().st_size,answer_vector=sha256(gold).hexdigest())
        (area/'verified.json').write_text(json.dumps(dict(**info,verified=reports),indent=2)+'\n')
        print(case,c,n,name,reports[name],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('case');p.add_argument('kind',nargs='?',default='')
    p.add_argument('--n',type=int);p.add_argument('--seed',type=int);p.add_argument('--folder',type=Path);p.add_argument('--partial',action='store_true')
    p.add_argument('--physical',action='store_true');p.add_argument('--request',type=Path);p.add_argument('--packet',type=Path);p.add_argument('--stats',type=Path);p.add_argument('--dates',nargs='+',type=int)
    a=p.parse_args()
    if a.action=='receive':
        out,work=receive(a.case,a.kind,a.request,a.packet,a.dates);a.stats.write_text(json.dumps(work,indent=2)+'\n')
        sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest()for v in out]))
    else:evaluate(a.case,a.seed,a.n,a.folder,a.partial,a.physical)
