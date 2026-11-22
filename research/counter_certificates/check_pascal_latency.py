"""Interleaved, affinity-pinned native hashing and protected-reader latency for genuine immutable snapshots."""

import argparse
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
import gc
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import shutil
import statistics
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns,sleep,thread_time_ns

from check_pascal_source_queries import read_range
from check_shared_window_service import wanted,workloads
import compact_snapshot_hash as compact
from ct_balance_log import route
import external_prefix_caps as caps
import flat_sorted_source as flat
import pascal_source_native as source
from pascal_window_cost import real_complete
import shared_window_codec as codec
from shared_window_service import release
import snapshot_hash_archive as binary
import snapshot_window_service as windows


MODES=("pascal","rfc","bplus")
SEED=785977


def choose_core():
    allowed=os.sched_getaffinity(0)
    def sample():
        result={}
        for row in Path("/proc/stat").read_text().splitlines():
            k,*rest=row.split()
            if k.startswith("cpu") and k[3:].isdigit():
                a=list(map(int,rest[:8]));result[int(k[3:])]=(sum(a),a[3]+a[4])
        return result
    before=sample();sleep(.6);after=sample()
    def load(i):
        total=after[i][0]-before[i][0];idle=after[i][1]-before[i][1]
        return 1-idle/max(1,total)
    def sibling(i):
        raw=Path(f"/sys/devices/system/cpu/cpu{i}/topology/thread_siblings_list").read_text().strip()
        out=[]
        for area in raw.split(','):
            vals=list(map(int,area.split('-')));out.extend(range(vals[0],vals[-1]+1))
        return out
    return min(allowed,key=lambda i:(sum(load(j) for j in sibling(i)),load(i),i))


def feasible(s,limit):
    bykey=defaultdict(list)
    for i,names in enumerate(s.labels):
        for k in set(names):bykey[k].append(i)
    starts=[];total=0
    for k,positions in sorted(bykey.items()):
        for a in range(len(positions)):
            total+=len(positions)-a
            starts.append((total,k,positions,a))
    prefixes=[v[0] for v in starts]
    chosen=Random(SEED).sample(range(total),min(total,limit))
    result=[]
    for x in chosen:
        j=bisect_right(prefixes,x);_,k,positions,a=starts[j]
        offset=x-(prefixes[j-1] if j else 0)
        result.append((k,positions[a],positions[a+offset]+1))
    return result,total


def list_jobs(s,case,layouts,limit,focused):
    result={}
    epoch=len(s.views['ordinary'])-1
    size,h,aux=release('ordinary',s.views['ordinary'][-1])
    names={route(k):k for row in s.labels for k in row}
    for name in ("pascal","rfc"):
        layout=layouts[name]
        _,a,b=layout.worst_interval()
        result["rank-worst-"+name]=("ordinary",[(a,b)])
        costs,order=real_complete(layout.keys,layout.directions())
        maximum,_,key,start,stop=order[0]
        assert maximum==costs['maximum']
        q=(key,start,stop,False)
        witness=layout.prove([q],s.raw)
        assert sum(isinstance(t,list) and t[0]==0 for t in witness[1])==maximum
        result['key-worst-'+name]=('ordinary',[[[epoch,size,h,names[key],start,stop,False,aux]]])
    intervals,total=feasible(s,limit)
    one=[[epoch,size,h,key,a,b,False,aux] for key,a,b in intervals]
    result['uniform-key-singles']=("ordinary",[[row] for row in one])
    if focused:return result,total
    result['uniform-key-batch']=("ordinary",[one])
    existing=workloads(s,case)
    for kind,names in (("ordinary",("one","sparse-32","sparse-256","dense")),("grouped",("sparse-32",))):
        for name in names:
            ids,_=existing[name]
            result[kind+'-'+name]=(kind,[[s.requests[kind][j] for j in ids]])
    return result,total


def field(data):return pack(">I",len(data))+data


def native_packet(proof,output):
    tokens=iter(proof[1]);ops=[]
    def visit():
        node=next(tokens)
        if node==2:
            visit();visit();ops.append(b'\x02')
        elif node[0]==0:ops.append(b'\x00'+pack('>Q',node[1])+node[2])
        else:ops.append(b'\x01'+node[1]+pack('>Q',node[2])+node[3])
    if proof[1]:visit()
    assert next(tokens,None) is None
    rows={i:v for answer in output for i,v in answer}
    assert [rows[i] for i in sorted(rows)]==proof[2]
    packet=pack('>I',len(ops))+b''.join(ops)+pack('>I',len(rows))+b''.join(pack('>Q',i)+field(rows[i]) for i in sorted(rows))
    joins=sum(v==b'\x02' for v in ops);leaves=sum(v[0]==1 for v in ops);hidden=len(ops)-joins-leaves
    return packet,dict(proofs=1,joins=joins,leaves=leaves,hidden=hidden,raw_hashes=len(rows),
                       structural_sha_blocks=2*(joins+leaves),raw_sha_blocks=sum((len(v)+73)//64 for v in rows.values()),
                       distinct_raw_bytes=sum(map(len,rows.values())),answers=sum(map(len,output)))


def compile_native(base):
    go=shutil.which('go') or '/usr/local/go/bin/go'
    program=Path(__file__).resolve().parent/'pascal_latency/main.go'
    binary_path=(base/'sha-read').resolve()
    subprocess.run([go,'build','-trimpath','-o',binary_path,program],check=True)
    return binary_path


@dataclass
class Prepared:
    full: list
    native: bytearray
    counts: dict


def prepare(case,end,out,root,archive,real,limit,focused):
    s,m,pa,bh,bh_image,journal,_,_=source.material(case,end,root,archive)
    layouts={"pascal":pa,"rfc":source.Layout(pa.rows,mode='rfc')}
    index=binary.Archive()
    for cut,rows in zip(m.cuts[1:],m.records,strict=True):index.publish(cut.size,rows)
    native=index.snapshot(len(m.cuts)-1);rawend=m.cuts[-1]
    heads={k:binary.Head(end,x.count,x.digest,-1) for k,x in layouts.items()};heads['bplus']=native.head
    contexts={};approved={}
    current=(real/'approved/pascal_source.id').read_text().strip()
    for kind in ('ordinary','grouped'):
        for mode in layouts:
            tip=real/(case+str(end)+('-rfc' if mode=='rfc' else ''))
            ctx=caps.decode((tip/(kind+'.context')).read_bytes())
            def verify(k=kind,v=mode,c=ctx):return source.context(k,s.trust,current,bh_image,s.images[k],s.host,s.notes,c,v)
            contexts[kind,mode]=verify;approved[kind,mode]=verify()
            assert approved[kind,mode].head.digest==heads[mode].digest
        # The original directory contract needs its public caller-held issuer journal. Extract it once, as on both immutable roots.
        prior=source.verified_journal(s.host,s.images[kind],s.receipts[kind]);sig=s.signature;held=bh.read_bytes()
        def old_verify(k=kind,j=prior,certificate=held):
            with TemporaryDirectory() as tmp:
                path=Path(tmp)/'original.receipt';path.write_bytes(certificate)
                return flat.cold(k,s.trust,bh_image,path,s.images[k],j,sig,s.host,s.notes)
        contexts[kind,'bplus']=old_verify;approved[kind,'bplus']=old_verify()
        assert approved[kind,'bplus'].anchor.last.digest==heads['bplus'].digest
    workloads_,universe=list_jobs(s,case,layouts,limit,focused)
    file=bytearray(b'PVtime01'+pack('>I',len(workloads_)));bench={};stats={}
    for name,(kind,groups) in workloads_.items():
        file.extend(field(name.encode()));per={k:Prepared([],bytearray(),defaultdict(int)) for k in MODES}
        for qs in groups:
            isrank=name.startswith('rank-')
            if isrank:
                a,b=qs
                normal=[(k,p,p+1,False) for k,p,_ in pa.rows[a:b]]
                truth=tuple(((p,s.raw[p]),) for _,p,_ in pa.rows[a:b])
            else:
                ids=sorted({rawend.epoch}|{x[0] for x in qs});view={i:s.views[kind][i] for i in ids}
                normal,_=windows.parameters(kind,s.sources[kind],view,qs,end,rawend.raw)
                old_packet,_=windows.build(s,m,index,kind,qs,mode='latest')
                truth=tuple(wanted(s,qs))
            for mode in MODES:
                maker=native if mode=='bplus' else layouts[mode]
                proof=maker.prove(normal,s.raw,positive_only=isrank)
                assert binary.read(heads[mode],normal,proof)==truth
                if isrank:
                    def call(packet,mode=mode,q=qs):return read_range(heads[mode],*q,packet)
                    warm=proof
                elif mode=='bplus':
                    def call(packet,q=qs,k=kind):return windows.read(approved[k,'bplus'],q,packet)
                    warm=old_packet
                else:
                    def call(packet,q=qs,k=kind,mode=mode):return source.read_query(approved[k,mode],q,packet)
                    warm=[b'PVquery1',old_packet[3],old_packet[4],compact.compact(heads[mode],normal,proof)]
                packed,_=codec.encode(warm)
                assert tuple(call(codec.decode(packed)))==truth
                dest=per[mode];dest.full.append((call,warm,packed))
                data,counts=native_packet(proof,truth);dest.native.extend(data)
                counts['wire_bytes']=len(packed)
                for k,v in counts.items():dest.counts[k]+=v
        for mode in MODES:
            e=per[mode];head=heads[mode];file.extend(field(mode.encode())+pack('>Q',head.count)+head.digest+pack('>I',len(e.full))+e.native)
        bench[name]=(kind,per);stats[name]={k:dict(v.counts) for k,v in per.items()}
    (out/(case+'.native')).write_bytes(file)
    return bench,contexts,stats,dict(case=case,raw_end=end,postings=pa.count,universe_feasible=universe,
        uniform_sample=len(workloads_['uniform-key-singles'][1]),source_image=current,old_flat_image=bh_image,
        original_flat_journal_sha256=sha256(journal).hexdigest(),roots={k:v.digest.hex() for k,v in heads.items()},
        fixture_sha256=sha256(file).hexdigest(),external_signed_size=s.sources['ordinary'][2],
        request_hashes={name:sha256(caps.encode(items)).hexdigest() for name,(_,items) in workloads_.items()},
        critical_queries={name:(list(items[0]) if name.startswith('rank-') else
                                 [items[0][0][3].hex(),items[0][0][4],items[0][0][5]])
                          for name,(_,items) in workloads_.items() if name.startswith(('rank-worst-','key-worst-'))})


def median(values):return statistics.median(values)


def timed(call,seed,rounds,target=4_000_000,cold=False):
    for m in MODES:call(m)
    inner=1
    if not cold:
        while inner<1024:
            t=thread_time_ns()
            for _ in range(inner):call(MODES[0])
            if thread_time_ns()-t>=target:break
            inner*=2
    rng=Random(seed);order=list(MODES);samples=[]
    for j in range(rounds):
        if j%3==0:rng.shuffle(order)
        for k in range(3):
            m=order[(j+k)%3];t=perf_counter_ns();cpu=thread_time_ns()
            for _ in range(inner):call(m)
            samples.append(dict(method=m,round=j,reps=inner,wall_ns=perf_counter_ns()-t,cpu_ns=thread_time_ns()-cpu))
    return samples


def summary(rows,clock):
    per={m:{} for m in MODES}
    for v in rows:per[v['method']][v['round']]=v[clock]/v['reps']
    summary={m:median(x.values()) for m,x in per.items()}
    def differences(a,b):
        x=sorted(per[a][r]/per[b][r] for r in per[a]);return [x[len(x)//4],median(x),x[3*len(x)//4]]
    return dict(median_suite_ns=summary,paired_pascal_over_rfc=differences('pascal','rfc'),paired_pascal_over_bplus=differences('pascal','bplus'))


def run(case,end,base,root,archive,real,python_rounds,native_rounds,core,uniform,focused):
    if min(python_rounds,native_rounds)<3 or uniform<1:raise ValueError('invalid sample or timing block count')
    os.sched_setaffinity(0,{core});base.mkdir(parents=True,exist_ok=True)
    binary_path=compile_native(base)
    start_load=Path('/proc/loadavg').read_text().strip()
    suites,contexts,counts,meta=prepare(case,end,base,root,archive,real,uniform,focused)
    meta.update(core=core,cpu=next(l.split(': ',1)[-1] for l in Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),
                python=sys.version,starting_load=start_load,python_rounds=python_rounds,native_rounds=native_rounds)
    go_out=base/(case+'-native.jsonl')
    with go_out.open('w') as dest,(base/(case+'-go-version')).open('w') as log:
        subprocess.run([binary_path,base/(case+'.native'),str(native_rounds),'6000',str(SEED)],stdout=dest,stderr=log,check=True)
    native_stats=defaultdict(list)
    for row in go_out.read_text().splitlines():
        v=json.loads(row);native_stats[v['Workload'],v['Raw']].append(dict(method=v['Method'],round=v['Round'],reps=v['Repetitions'],wall_ns=v['WallNS'],cpu_ns=v['CPUNS']))
    native_summary={name:{label:{clock:summary(native_stats[name,raw],clock) for clock in ('cpu_ns','wall_ns')}
                          for label,raw in [('tree',False),('tree_and_raw',True)]} for name in suites}
    python_data={};bounds={}
    def sample(label,call,rounds,*,cold=False):
        data=timed(call,SEED+len(python_data),rounds,cold=cold);python_data[label]=data
        bounds[label]={q:summary(data,q) for q in (('wall_ns',) if cold else ('cpu_ns','wall_ns'))}
    gc.disable()
    try:
        for name,(_,per) in suites.items():
            def checked(mode,decode):
                for call,decoded,packed in per[mode].full:call(codec.decode(packed) if decode else decoded)
            sample(name+':protected',lambda mode:checked(mode,False),python_rounds)
            if name in ('rank-worst-rfc','ordinary-sparse-32','ordinary-dense'):
                sample(name+':transport',lambda mode:checked(mode,True),python_rounds)
        sample('ordinary:source-context',lambda m:contexts['ordinary',m](),python_rounds,cold=True)
    finally:gc.enable()
    (base/(case+'-python.json')).write_text(json.dumps(python_data)+'\n')
    meta.update(final_load=Path('/proc/loadavg').read_text().strip(),native_code_sha256=sha256(binary_path.read_bytes()).hexdigest())
    report=dict(metadata=meta,counts=counts,native=native_summary,protected=bounds)
    (base/(case+'-latency.json')).write_text(json.dumps(report,sort_keys=True)+'\n')
    return meta


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/pascal-latency-2026-11-22'));p.add_argument('--root',type=Path,default=Path('tmp'))
    p.add_argument('--source',type=Path,default=Path('tmp/pascal-source-2026-11-22'));p.add_argument('--old',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'))
    p.add_argument('--python-rounds',type=int,default=9);p.add_argument('--native-rounds',type=int,default=21);p.add_argument('--core',type=int);p.add_argument('--uniform',type=int,default=96)
    p.add_argument('--focused',action='store_true',help='Repeat both rank extremes, actual per-key extremes and independent feasible keyed windows')
    a=p.parse_args();core=choose_core() if a.core is None else a.core
    print(json.dumps(run(a.case,a.end,a.out,a.root,a.old,a.source,a.python_rounds,a.native_rounds,core,a.uniform,a.focused),sort_keys=True))
