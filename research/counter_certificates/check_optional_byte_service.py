"""Serve the screened mixed Go source from one genuine stock receipt, with a matched receipt-free full stream."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from struct import pack,unpack_from
from tempfile import TemporaryDirectory
from time import perf_counter_ns,sleep

from build_byte_row_projection import ROOT,HOST,ID
import byte_row_projection as byte
from check_byte_row_projection import guards
from check_interleaved_cold_cost import cpu
from check_optional_byte_budget import load_original
from check_shared_window_genesis import config
from check_source_cut_transport import TAG,BLOCKS,transform,restore
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import go_checksum_transport as checksum
from multihead_repair_receiver import best_transport,transport
from native_reorder_tape import natural,take
from packed_digit_runs import require
import partial_raw_gap_service as integrity
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions


ENTRY=Path(__file__).resolve();JOBS=('tip-single','mixed-256','previous-210')


def unpack(data,*,row_list=False,expected_dates=None):
    if data[:4]==b'BYS1':
        require(len(data)>=8,'truncated separate receipt');n=unpack_from('>I',data,4)[0]
        require(8<n+8<=len(data),'missing separate original proof')
        proof=transport(data[8:8+n]);obj=checksum.restore(transport(data[8+n:]),raw_rows=row_list,expected_dates=expected_dates)
        require(obj[0]==b'BYlog001' and obj[2]==b'','unexpected separate stock proof')
        obj[2]=proof;return obj
    return checksum.restore(transport(data),raw_rows=row_list,expected_dates=expected_dates)


def setup(k,seal):
    d,raw,plans,signal,dates,protected,requests,answers=load_original()
    base=d/'budget';out=base/(str(k)+'-service');out.mkdir(exist_ok=True)
    indices=caps.decode((base/(str(k)+'.indices')).read_bytes());ids=set(indices)
    require(len(ids)==len(indices)==k and indices==sorted(ids) and not ids&protected,'not the chosen publication')
    pages=byte.prepare(raw,[p if i in ids else [] for i,p in enumerate(plans)],dates)
    require(pages.job==(base/(str(k)+'.job')).read_bytes() and pages.journal==(base/(str(k)+'.journal')).read_bytes(),
            'different original private source or public statement')
    receipt=(base/(str(k)+'.receipt')).read_bytes() if seal else b''
    if seal:require((base/(str(k)+'.verified')).read_bytes()==pages.journal,'missing actual stock-verified journal')
    literal=out/'literal'
    if not literal.exists():
        candidates=(best_transport([b'RGfull01',signal,dates,j,genesis.record_tape(raw,j)])[0] for j in range(3))
        literal.write_bytes(min(candidates,key=len))
    _,sig,cal,layout,tape=transport(literal.read_bytes())
    require(signal==sig and cal==dates and genesis.records(tape,layout,len(raw))==raw,'unmatched strongest literal')
    (out/'dates').write_bytes(caps.encode(dates))
    common=None
    original=Path('tmp/go-scaled-direct-2026-11-22')
    for name in JOBS:
        folder=out/name;folder.mkdir(exist_ok=True);source=original/name
        ask=(source/'request').read_bytes();gold=(source/'golden').read_bytes();(folder/'req').write_bytes(ask);(folder/'expected').write_bytes(gold)
        obj=byte.delivery(pages,raw,len(raw),answers[name],dates,requests[name],signal,receipt)
        require(common is None or common==obj,'different supposedly shared original wire');common=obj
    plain=list(common);plain[2]=b''
    for name,value in [('literal',transport(literal.read_bytes())),('mixed',plain)]:
        slot=out/('structured-'+name)
        existing=base/('structured-'+name)
        if not slot.exists():
            previous=existing.read_bytes() if existing.exists() else None
            suitable=previous is not None and checksum.restore(transport(previous))==value
            slot.write_bytes(previous if suitable else checksum.strongest(value)[0])
        require(checksum.restore(transport(slot.read_bytes()))==value,'different losslessly encoded original source')
    strong_literal=min((literal.read_bytes(),(out/'structured-literal').read_bytes()),key=len);(out/'literal-strong').write_bytes(strong_literal)
    if not seal:
        require(transport((base/(str(k)+'.warm')).read_bytes())==common,'different screened message')
        return
    # All alternatives preserve one identical conventional SDK receipt and verification entry point.
    options=[];standard_warm=(base/(str(k)+'.warm')).read_bytes();coded_warm=(out/'structured-mixed').read_bytes();template=transport(coded_warm)
    for action in [-1,*range(len(BLOCKS))]:
        offer=list(common)
        if action>=0:offer[2]=TAG+bytes([action])+transform(receipt,action)
        wire,method=best_transport(offer);options.append((len(wire),wire,'generic/'+method,action))
        coded=list(template);require(coded[0]==checksum.MIXED,'missing structured authenticated source');coded[3]=offer[2]
        wire,method=best_transport(coded);options.append((len(wire),wire,'checksum/'+method,action))
        proof,method=best_transport(offer[2])
        for name,background in [('generic',standard_warm),('checksum',coded_warm)]:
            wire=b'BYS1'+pack('>I',len(proof))+proof+background;options.append((len(wire),wire,name+'/separate-'+method,action))
    length,wire,method,action=min(options,key=lambda x:x[0]);decoded=unpack(wire);decoded[2]=restore(decoded[2]);require(decoded==common,'different stock source after transmission')
    (out/'wire').write_bytes(wire);metadata=dict(hidden_rows=k,full_rows=len(raw)-k,receipt_bytes=len(receipt),receipt_sha256=sha256(receipt).hexdigest(),
                original_job_sha256=sha256(pages.job).hexdigest(),source_id=ID.read_text().strip(),stock_journal=pages.journal.hex(),
                codec=method,seal_shuffle=action,cold_bytes=length,literal_bytes=len(strong_literal),generic_literal_bytes=literal.stat().st_size,
                generic_cold_bytes=min(n for n,_,m,_ in options if m.startswith('generic/')),candidates=[(n,m,a) for n,_,m,a in options],
                identical_applications=list(JOBS),proof_work=pages.work)
    (out/'price.json').write_text(json.dumps(metadata,indent=2)+'\n');print(json.dumps(metadata),flush=True)


def child(method):
    start=perf_counter_ns();cpu0=cpu();_,trust,_,wasm,vm,notes=config('go');area=Path('input')
    dates=caps.decode((area/'dates').read_bytes());qs=read_questions(codec.decode((area/'req').read_bytes()))
    obj=unpack((area/'wire').read_bytes(),row_list=method!='byte',expected_dates=dates);guard,spec=guards('go',True)
    metadata=json.loads((guard.parent/'profile.json').read_bytes())
    require(metadata['policy']==trust.policy.hex() and metadata['sha256']==sha256(guard.read_bytes()).hexdigest(),'wrong sparse original policy')
    require(metadata['wasm_function']=='55d0ed588c529962a8c8c9505629d271574a301bfe4393fb29a9e44f6361cb77','unregistered observed function')
    counters={}
    def evaluated(binary,frames,needles):
        result,work=spec[0](binary,frames,needles,statistics=True);counters.update(work);return result
    if method=='byte':
        require(obj[0]==b'BYlog001' and obj[2],'missing actual universal stock evidence')
        obj[2]=restore(obj[2]);ans,stats=byte.read(trust,'ordinary',dates,qs,obj,ID.read_text().strip(),Path('stock-verifier').resolve(),
                                                  guard,notes,predicate=(evaluated,spec[1],'intervals'))
    else:
        tag,sig,cal,*fields=obj;require(tag in (b'RGfull01',b'RGrows01') and cal==dates,'wrong full original source')
        raw=fields[0] if tag==b'RGrows01' else genesis.records(fields[1],fields[0],dates[-1]);nbytes=sum(map(len,raw))
        if method=='literal-wasm':
            ans,stats=genesis.read_rows(trust,'ordinary',dates,qs,sig,raw,vm,wasm,notes,transport_batch=256)
        else:
            leaves=[TreeHash.leaf(v) for v in raw];issued,high=integrity.raw_context(trust,dates,qs,sig,leaves,notes)
            keys=evaluated(guard,[(len(v),[(128,v)] if v else []) for v in raw],spec[1]);ans,used=integrity.answer(trust,'ordinary',dates,qs,issued,leaves,keys,raw.__getitem__)
            stats=dict(external_signed_size=high,returned_positions=len(used))
        stats.update(receipt_bytes=0,supplied_original_bytes=nbytes,masked_bytes=0)
    stats.update(verify_ns=perf_counter_ns()-start,verify_cpu=cpu()-cpu0,**counters)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in ans]));print(json.dumps(stats),file=sys.stderr)


def check(k,rounds,core,*,memory=False):
    out=ROOT/'go49152/budget'/(str(k)+'-service');store,_,_,wasm,vm,notes=config('go');guard,_=guards('go',True)
    modes=['byte','literal-gcc','literal-wasm'];report={}
    for name in JOBS[:1] if memory else JOBS:
        folder=out/name;gold=(folder/'expected').read_bytes();stats={m:[] for m in modes}
        for r in range(rounds):
            for mode in modes[r%len(modes):]+modes[:r%len(modes)]:
                with TemporaryDirectory() as tmp:
                    wd=Path(tmp);assets=[store/'trust',notes,guard,guard.parent/'profile.json']
                    if mode=='byte':assets.append(ID)
                    if mode=='literal-wasm':assets.extend((wasm,vm))
                    for f in assets:
                        dest=wd/f;dest.parent.mkdir(exist_ok=True,parents=True);dest.symlink_to(f.resolve())
                    if mode=='byte':(wd/'stock-verifier').symlink_to(HOST.resolve())
                    public=wd/'input';public.mkdir();(public/'dates').symlink_to((out/'dates').resolve());(public/'req').symlink_to((folder/'req').resolve())
                    (public/'wire').symlink_to((out/('wire' if mode=='byte' else 'literal-strong')).resolve())
                    env=dict(os.environ,RAYON_NUM_THREADS='1',GOMAXPROCS='1',OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',PYTHONDONTWRITEBYTECODE='1')
                    env.pop('RISC0_DEV_MODE',None)
                    command=['taskset','-c',str(core),sys.executable,ENTRY,'child',str(k),'--method',mode]
                    if memory:
                        from bench_temporal_native_source import process_tree_memory
                        high=0;count=0;stdout=wd/'stdout';stderr=wd/'stderr'
                        with stdout.open('wb') as so,stderr.open('wb') as se:
                            worker=subprocess.Popen(command,cwd=wd,env=env,stdout=so,stderr=se)
                            while worker.poll() is None:
                                high=max(high,process_tree_memory(worker.pid));count+=1;sleep(.02)
                        if worker.returncode:raise RuntimeError(stderr.read_text())
                        require(stdout.read_bytes()==gold,'different original result when measuring memory')
                        stats[mode].append(dict(json.loads(stderr.read_bytes()),scope_pss_kib=high,samples=count))
                    else:
                        p=subprocess.run(command,cwd=wd,env=env,capture_output=True)
                        if p.returncode:raise RuntimeError(p.stderr.decode())
                        require(p.stdout==gold,'true original answer changed');stats[mode].append(json.loads(p.stderr))
        report[name]={m:dict(median_seconds=median(v['verify_ns'] for v in vs)*1e-9,median_cpu=median(v['verify_cpu'] for v in vs),
                           all_seconds=[v['verify_ns']*1e-9 for v in vs],work=vs[0]) for m,vs in stats.items()}
        print(name,{m:round(v['median_seconds'],3) for m,v in report[name].items()},flush=True)
        (out/('memory.json' if memory else 'checked.json')).write_text(json.dumps(dict(core=core,rounds=rounds,applications=report),indent=2)+'\n')
    if not memory:negative(k)


def negative(k):
    base=ROOT/'go49152/budget';out=base/(str(k)+'-service');dates=caps.decode((out/'dates').read_bytes())
    q=read_questions(codec.decode((out/'tip-single/req').read_bytes()));_,trust,_,_,_,notes=config('go');guard,spec=guards('go',True)
    obj=unpack((out/'wire').read_bytes(),expected_dates=dates);obj[2]=restore(obj[2]);header=BytesIO(obj[6]);pos=0;found={}
    for i in range(dates[-1]):
        n=natural(header);shape=take(header,natural(header));m=byte.decode_plan(n,shape);visible=n-sum(b-a for a,b,_ in m)
        if visible:found.setdefault(bool(m),pos)
        pos+=visible
        if len(found)==2:break
    require(len(found)==2,'need both supervised and unsupervised original rows')
    tests=[]
    for partial,at in found.items():
        wrong=list(obj);data=bytearray(wrong[8]);data[at]^=1;wrong[8]=bytes(data)
        tests.append(('wrong public byte on '+('certified partial row' if partial else 'ordinary fully sent row'),wrong))
    other=list(obj);other[2]=(ROOT/'go144/exact.receipt').read_bytes();tests.append(('other true Go receipt',other))
    reasons={}
    for why,v in tests:
        try:byte.read(trust,'ordinary',dates,q,v,ID.read_text().strip(),HOST,guard,notes,predicate=spec)
        except ValueError as exc:reasons[why]=str(exc)
        else:raise AssertionError('accepted '+why)
    (out/'negative.json').write_text(json.dumps(reasons,indent=2)+'\n')


def first_stock(k,core):
    """Use a separately compressed genuine receipt without recompressing the already checked multi-MB evidence."""
    base=ROOT/'go49152/budget';out=base/(str(k)+'-service');job=base/(str(k)+'.job')
    require(job.with_suffix('.verified').read_bytes()==job.with_suffix('.journal').read_bytes(),'missing verified input-specific stock proof')
    receipt=job.with_suffix('.receipt').read_bytes();warm=(out/'structured-mixed').read_bytes()
    choices=[]
    for i in (-1,*range(len(BLOCKS))):
        value=receipt if i<0 else TAG+bytes([i])+transform(receipt,i)
        data,kind=best_transport(value);choices.append((len(data),data,kind,i))
    length,part,kind,i=min(choices,key=lambda v:v[0]);wire=b'BYS1'+pack('>I',length)+part+warm
    (out/'first-stock.wire').write_bytes(wire);truth=unpack(wire);require(restore(truth[2])==receipt,'different stock receipt')
    store,_,_,_,_,notes=config('go');guard,_=guards('go',True);answers={}
    for name in JOBS:
        folder=out/name
        with TemporaryDirectory() as tmp:
            wd=Path(tmp);links=[store/'trust',notes,guard,guard.parent/'profile.json',ID]
            for f in links:
                link=wd/f;link.parent.mkdir(exist_ok=True,parents=True);link.symlink_to(f.resolve())
            (wd/'stock-verifier').symlink_to(HOST.resolve());public=wd/'input';public.mkdir()
            for key,src in [('req',folder/'req'),('dates',out/'dates'),('wire',out/'first-stock.wire')]:
                (public/key).symlink_to(src.resolve())
            env=dict(os.environ,RAYON_NUM_THREADS='1',GOMAXPROCS='1',OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',PYTHONDONTWRITEBYTECODE='1')
            env.pop('RISC0_DEV_MODE',None)
            p=subprocess.run(['taskset','-c',str(core),sys.executable,ENTRY,'child',str(k),'--method','byte'],cwd=wd,env=env,capture_output=True)
            if p.returncode:raise RuntimeError(p.stderr.decode())
            require(p.stdout==(folder/'expected').read_bytes(),'different old output in first genuine mixed package');answers[name]=json.loads(p.stderr)
            result=dict(bytes=len(wire),literal=(out/'structured-literal').stat().st_size,stock=len(receipt),compressed_stock=length,
                        stock_codec=kind,stock_shuffle=i,sha256=sha256(wire).hexdigest(),applications=answers)
            (out/'first-stock.json').write_text(json.dumps(result,indent=2)+'\n');print(name,len(wire),length,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','pack','check','child','first-stock'));p.add_argument('budget',type=int)
    p.add_argument('--method',choices=('byte','literal-gcc','literal-wasm'));p.add_argument('--rounds',type=int,default=3);p.add_argument('--core',type=int,default=75);p.add_argument('--memory',action='store_true')
    a=p.parse_args()
    if a.action=='child':child(a.method)
    elif a.action=='check':check(a.budget,a.rounds,a.core,memory=a.memory)
    elif a.action=='first-stock':first_stock(a.budget,a.core)
    else:setup(a.budget,a.action=='pack')
