"""One physical archive for genuine RFC inclusion/consistency and complete historical named VIndex windows."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time
from types import SimpleNamespace

from bench_backward_radix_store import Native,native_verify,signed_original
from bench_native_block_price import OUT as RAW
from bench_native_point_cache_gain import OUT as MAP,BASE,FULL
from check_ct_certified_service import policy
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency,verify_inclusion
from vindex_cold_windows import authenticate_raw


HERE=Path(__file__).resolve()
OUT=Path('tmp/combined-original-archive-2026-11-25')


def link(src,dest):
    if dest.exists() and os.path.samefile(src,dest):return
    with TemporaryDirectory(dir=dest.parent) as tmp:
        new=Path(tmp)/'selected'
        os.link(src,new)
        new.replace(dest)


def prepare(case,certificates=False,exchanges=False,batch=False,global_pair=False):
    name=FULL[case];original=BASE/name;keys=MAP/name;out=OUT/name
    base=original/'native-controls/cut-none';out.mkdir(exist_ok=True,parents=True)
    reference=decode((original/'reference').read_bytes())
    pos=RAW/case/'causal-competition'
    dates,rawroots,_=decode((pos/'origin').read_bytes())
    p=decode((original/'mpt-pins').read_bytes())
    require(len(p)==len(rawroots)+1,"incorrect real raw and original index calendar")
    selected={'largest':'k1-unit-largest','first':'k1-unit-first','greedy':'k1-unit','discount':'k1-discount'}
    modes={'largest-causal':('largest','causal'),'first-causal':('first','causal'),'greedy-causal':('greedy','causal'),
           'discount-causal':('discount','causal'),'discount-mean':('discount','mean'),'discount-guard':('discount','guard')}
    joint=Path('tmp/combined-native-allocations-2026-11-25')/name
    for l in ('mean','guard'):
        if (joint/l/'plan.json').is_file():modes['joint-'+l]=(None,l)
    exact_sources={}
    if certificates:
        exact_sources['exact-aligned']=RAW/case/'hard-quota-guard-0'
        exact_sources['exact-all-guard']=RAW/case/'all-words-guard-2'
        if (RAW/case/'all-words-guard-0'/'direct.json').is_file():
            exact_sources['exact-all']=RAW/case/'all-words-guard-0'
        modes.update({tag:('discount',tag) for tag in exact_sources})
    if exchanges:
        for tag,key in (('raw-exchanged','discount'),('both-exchanged','discount-swap')):
            exact_sources[tag]=RAW/case/'unrestricted-bounds'/'exchanged'
            modes[tag]=(key,tag)
        modes['full-exchanged-causal']=('full-swap','causal')
    if batch:
        exact_sources['batch-exchanged']=RAW/case/'unrestricted-bounds'/'exchanged'
        modes['batch-exchanged']=('batch-discount','batch-exchanged')
        modes['batch-full-causal']=('batch-full','causal')
    if global_pair:
        global_dir=Path('tmp/joint-unrestricted-native-history-2026-11-25')/name
        exact_sources['joint-exchanged']=global_dir
        modes['joint-exchanged']=('global-swap','joint-exchanged')
    for tag,(key,raw) in modes.items():
        d=out/('cut-'+tag);d.mkdir(exist_ok=True)
        for f in base.iterdir():
            if f.name!='raw-perfect':link(f,d/f.name)
        if key is None:link(joint/raw/'cache',d/'cache')
        elif key=='global-swap':link(global_dir/'cache',d/'cache')
        elif key in ('discount-swap','full-swap'):link(keys/('exchanged-'+key.split('-')[0])/'cache',d/'cache')
        elif key in ('batch-discount','batch-full'):link(keys/('batched-exchange-'+key.split('-')[1])/'cache',d/'cache')
        else:link(keys/('cut-'+selected[key]+'-repair8')/'cache',d/'cache')
        (d/'raw-calendar').write_bytes(encode([dates,rawroots]))
        if tag in exact_sources:
            directory=exact_sources[tag]
            if tag=='exact-aligned':
                link(directory/'words.cache',d/'raw-runs')
            else:
                for f in ('raw-runs','raw-suffix'):link(directory/f,d/f)
        elif raw=='causal':
            levels=d/'raw-levels';levels.mkdir(exist_ok=True)
            for f in (pos/'levels').iterdir():link(f,levels/f.name)
        else:
            origin=pos if raw=='mean' else RAW/case/'guard-2'
            link(joint/raw/'raw-runs' if key is None else origin/'smaller-runs.cache',d/'raw-runs')
    return out,original,reference,p,dates,rawroots,modes


def checks(items,db,dates,rawroots,pins):
    bytes_out=0;cpu={'named':0,'position':0,'consistency':0};raw_sha={k:0 for k in cpu}
    key_sha=0;identity=sha256()
    for task in items:
        begin=process_time();db.common.begin_query()
        kind=task[0]
        if kind=='named':
            _,e,n,raw,qs=task[1]
            db.held_map_root=pins[e]
            packet=db.proof(e,n,raw,qs)
        else:
            _,e,index=task;n=dates[e-1];root=rawroots[e-1]
            cut=SimpleNamespace(n=n,root=root,subroot=db.common.raw_root)
            packet=(consistency_path(cut,index) if kind=='consistency' else
                    [db.common.raw(index),inclusion_path(cut,index)])
        cpu[kind]+=process_time()-begin
        costs=db.common.raw_backend.work
        raw_sha[kind]+=costs.get('hashes',costs.get('join_hashes',0)+costs.get('leaf_hashes',0))
        if kind=='named':
            key_sha+=db.index.hash_calls
            got=native_verify(pins[e],n,raw,qs,decode(encode(packet)))
            require(sha256(encode([[[p,sha256(v).digest()] for p,v in group] for group in got])).digest()==task[2],
                    "wrong native original name or returned bytes")
        elif kind=='consistency':
            from bisect import bisect_left
            prior=TreeHash.empty if index==0 else rawroots[bisect_left(dates,index)]
            verify_consistency(index,n,prior,root,tuple(packet))
        else:verify_inclusion(n,index,TreeHash.leaf(packet[0]),root,tuple(packet[1]))
        wire=encode(packet);bytes_out+=len(wire);identity.update(sha256(wire).digest())
    return dict(cpu_s=cpu,total_cpu=sum(cpu.values()),native_raw_fresh=raw_sha,native_map_fresh=key_sha,
                proof_bytes=bytes_out,evidence_sha256=identity.hexdigest())


def cold(folder,input_file,*,regular_kernel=False,routing_slots=None,route_exceptions=False):
    tasks,pins,dates,rawroots=decode(input_file.read_bytes())
    before=process_time()
    with Native(folder) as db:
        if regular_kernel:
            from functools import lru_cache
            from regular_posting_exceptions import FILENAME, Store
            require(not (folder/FILENAME).exists() and (folder/'post-perfect').is_file(),
                    'empty-exception benchmark requires an unmodified regular archive')
            backend = Store.baseline(db.common)
            db.stack.callback(backend.close)
            if routing_slots is None:
                db.common.post_root = lru_cache(maxsize=256)(backend.root)
            else:
                backend.enable_slot_routing(slots=decode(routing_slots.read_bytes()))
        elif route_exceptions and hasattr(db.common,'post_backend'):
            db.common.post_backend.enable_slot_routing()
        require(db.common.authority()[-1]==dates,"calendar differs from source package")
        startup=process_time()-before
        input_reads,input_bytes=db.common.meta.calls,db.common.meta.bytes
        result=checks(tasks,db,dates,rawroots,pins)
        peak = next(line for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("VmHWM:"))
        result.update(startup_cpu_s=startup,peak_rss_kib=int(peak.split()[1]),
                      data_index_reads=db.common.meta.calls-input_reads,data_index_bytes=db.common.meta.bytes-input_bytes)
        return result


def authority(folder,pins,dates,rawroots,registered):
    # A clean verifier builds every true raw and original map head using the authorized mapper.
    from live_vindex_release import LiveVIndex
    from vindex_external_audit import VALUE
    from vindex_history import leaf
    name,policy_hash,wasm_path,driver_path,notes_path=registered
    wasm,driver,notes=Path(wasm_path),Path(driver_path),Path(notes_path)
    require(sha256(wasm.read_bytes()).digest()==policy_hash,"unregistered original policy")
    with Native(folder) as db:
        original=db.common.authority()
        require(original[0]==b'RdReplay' and original[1]==name and original[2]==policy_hash and
                original[-1]==dates,"unrecognized original enrollment")
        signed=authenticate_raw(name,dates[-1],rawroots[-1],original[3],notes)
        raw=Directory(TreeHash,True);archive=LiveVIndex();posts={};start=0
        with policy(driver,wasm,policy_hash) as project:
            for e,end in enumerate(dates,1):
                dirty=set()
                for a in range(start,end,128):
                    rows=[db.common.raw(p) for p in range(a,min(a+128,end))]
                    for i,(row,ns) in enumerate(zip(rows,project(rows),strict=True),a):
                        raw.append_leaf(TreeHash.leaf(row))
                        for k in set(ns):
                            if k not in posts:posts[k]=Directory(TreeHash,True)
                            posts[k].append_leaf(leaf(i));dirty.add(k)
                charges={k:VALUE.pack(0,0,posts[k].count,posts[k].root()) for k in dirty}
                require(raw.root()==rawroots[e-1] and archive.publish(charges)==pins[e],"independent raw or native root changed")
                start=end
        return signed


def measure(case,core,rounds,raw_queries,joint=False,certificates=False,exchanges=False,batch=False,global_pair=False):
    os.sched_setaffinity(0,{core})
    folder,original,reference,pins,dates,rawroots,modes=prepare(case,certificates,exchanges,batch,global_pair)
    if joint:require('joint-mean' in modes and 'joint-guard' in modes,"joint native word plans are not ready")
    else:modes={k:v for k,v in modes.items() if not k.startswith('joint-')}
    if certificates:
        controls={'first-causal','greedy-causal','discount-causal','discount-mean','joint-mean'}
        modes={k:v for k,v in modes.items() if k.startswith('exact-') or k in controls}
    if exchanges:
        names={'first-causal','greedy-causal','joint-mean','discount-mean','raw-exchanged',
               'both-exchanged','full-exchanged-causal'}
        modes={k:v for k,v in modes.items() if k in names}
    if batch:
        names={'first-causal','greedy-causal','joint-mean','discount-mean','batch-exchanged','batch-full-causal','joint-exchanged'}
        modes={k:v for k,v in modes.items() if k in names}
    if global_pair:
        require(joint and batch and 'joint-exchanged' in modes, "joint empirical run requires the full matched controls")
    plan,_,gold,*_=reference
    tasks=[['named',q,g] for q,g in zip(plan,gold,strict=True)]
    rng=Random(601330)
    for i in range(raw_queries):
        e=rng.randrange(1,len(dates)+1)
        if i%2:
            k=rng.randrange(e);pos=0 if k==0 else dates[k-1]
            tasks.append(['consistency',e,pos])
        else:tasks.append(['position',e,rng.randrange(dates[e-1])])
    rng.shuffle(tasks)
    all_rows={m:[] for m in modes};tariffs={};gold_hash=None
    with TemporaryDirectory() as tmp:
        q=Path(tmp)/'original_scope';q.write_bytes(encode([tasks,pins,dates,rawroots]))
        name='go' if case.startswith('go') else case
        _,trust,_,wasm,driver,notes=config('go' if name=='go' else 'sabre')
        registry=Path(tmp)/'registered';registry.write_bytes(encode([name,trust.policy,*[str(x.resolve()) for x in (wasm,driver,notes)]]))
        terminal=subprocess.run([sys.executable,HERE,'authority',(folder/'cut-discount-mean').resolve(),q,registry],
                                capture_output=True,cwd=tmp)
        require(terminal.returncode==0,terminal.stderr.decode()[-600:])
        signed=int(terminal.stdout)
        for rep in range(rounds):
            order=list(modes);rng.shuffle(order)
            for mode in order:
                d=folder/('cut-'+mode)
                p=subprocess.run([sys.executable,HERE,'cold',d.resolve(),q],cwd=tmp,capture_output=True)
                require(p.returncode==0,p.stderr.decode()[-750:])
                row=json.loads(p.stdout);all_rows[mode].append(row)
                if gold_hash is None:gold_hash=row['evidence_sha256']
                require(row['evidence_sha256']==gold_hash,"raw, original key or chronological proof differs by private layout")
                tariffs[mode]=sum(f.stat().st_size for f in d.rglob('*') if f.is_file())
    med={m:{k:median(x['cpu_s'][k] for x in vs) for k in ('named','position','consistency')} for m,vs in all_rows.items()}
    for m,vs in all_rows.items():med[m]['total']=median(x['total_cpu'] for x in vs)
    scopes=[SimpleNamespace(end=0,raw=TreeHash.empty),*[SimpleNamespace(end=n,raw=r) for n,r in zip(dates,rawroots,strict=True)]]
    upstream=signed_original(folder/'cut-discount-mean',pins,scopes)
    report='exchanged.json' if exchanges else ('certified.json' if certificates else ('all-plans.json' if joint else 'full.json'))
    if batch:report='batch-exchanged.json'
    if global_pair:report='all-native-joint.json'
    save_report(folder/report,dict(case=case,original_external_size=signed,upstream_signed_service=upstream,
                epochs=len(dates),physical_bytes=tariffs,rounds=rounds,core=core,named_batches=len(plan),
                named_windows=sum(len(q[4]) for q in plan),raw_questions=raw_queries,
                original_evidence_sha256=gold_hash,median_cpu_s=med,raw_results=all_rows))
    print(case,[(m,tariffs[m],round(times['total'],3)) for m,times in med.items()],flush=True)


if __name__=='__main__':
    if sys.argv[1] in ('cold','cold-regular-kernel','cold-routed-regular','cold-routed-exceptions'):
        mode = sys.argv[1]
        print(json.dumps(cold(Path(sys.argv[2]),Path(sys.argv[3]),
            regular_kernel=mode in ('cold-regular-kernel','cold-routed-regular'),
            routing_slots=Path(sys.argv[4]) if mode=='cold-routed-regular' else None,
            route_exceptions=mode=='cold-routed-exceptions')))
    elif sys.argv[1]=='authority':
        _,pins,dates,raw=decode(Path(sys.argv[3]).read_bytes());print(authority(Path(sys.argv[2]),pins,dates,raw,decode(Path(sys.argv[4]).read_bytes())))
    else:
        p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--core',type=int,required=True)
        p.add_argument('--rounds',type=int,default=5);p.add_argument('--joint',action='store_true');p.add_argument('--raw-queries',type=int,default=1000)
        layout=p.add_mutually_exclusive_group()
        layout.add_argument('--certificates',action='store_true');layout.add_argument('--exchanges',action='store_true')
        layout.add_argument('--batched',action='store_true')
        p.add_argument('--global-pair',action='store_true')
        a=p.parse_args();measure(a.case,a.core,a.rounds,a.raw_queries,a.joint,a.certificates,a.exchanges,a.batched,a.global_pair)
