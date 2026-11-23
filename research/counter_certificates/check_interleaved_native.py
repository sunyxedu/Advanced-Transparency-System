"""Price and independently open interleaved raw-to-history validation on actual signed log heads."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import zstandard
from bench_temporal_native_source import inputs
from check_extension_crossover import brotli_bytes
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from interleaved_native_source import prepare,read
from interleaved_replay import Relay,build
from packed_digit_runs import require
from remote_native_residual import named
import shared_window_codec as codec
from shared_window_genesis import public_request
from shared_window_service import read_questions

HOME=Path('tmp/interleaved-native-2026-11-23')
ENTRY=Path(__file__).resolve()


def emit(v):
    return caps.encode([sha256(caps.encode(x)).digest() for x in v])


def inputs_for(case,role):
    return inputs(case,role,'archive' if case=='large' else 'sparse')


def materialize(case,role,rectangles=False):
    dates,rawfile,qf,gold=inputs_for(case,role)
    query=read_questions(codec.decode(qf.read_bytes()))
    _,issued,n=public_request(dates,query)
    s=obtain('go' if case=='large' else case,n)
    epochs=sorted(issued) or [0]
    values=[named(k,i)+TreeHash.leaf(s.raw[i]) for i,ks in enumerate(s.labels[:n]) for k in sorted(set(ks))]
    states={}
    area=HOME/case/role;area.mkdir(exist_ok=True,parents=True)
    (area/'calendar').write_bytes(caps.encode(dates))
    (area/'request').write_bytes(qf.read_bytes())
    (area/'expected').write_bytes(gold.read_bytes())
    profiles=[('remote',0,'literal'),('direct',0,'block'),('one',1,'exact' if len(values)<=1000 else 'block'),
              ('eight',8,'block'),('64',64,'block')]
    if rectangles:profiles=[('rect'+str(b),b,'rectangle') for b in (0,1,8,64)]
    for name,b,method in profiles:
        tapes,counts,reverse,planning=prepare(values,dates,epochs,role,s.trust.rules(),b,method=method)
        common=caps.encode([b'ILreplay',counts,len(tapes),reverse])
        (area/(name+'.head')).write_bytes(common)
        sizes=[]
        for j,tape in enumerate(tapes):
            path=area/(name+f'-{j}.zst')
            compressed=zstandard.ZstdCompressor(level=22).compress(tape)
            path.write_bytes(compressed)
            sizes.append(dict(plain=len(tape),zstd22=len(compressed),br11=len(brotli_bytes(tape,compress=True))))
        states[name]=dict(capacity=b,planner=method,geometry=planning,tapes=sizes,header=len(common),
                          transmitted=len(common)+sum(x['zstd22'] for x in sizes),
                          complete_pair=rawfile.stat().st_size+len(common)+sum(x['zstd22'] for x in sizes))
    report=dict(case=case,role=role,n=n,occurrences=len(values),requests=len(query),source_bytes=rawfile.stat().st_size,
                epochs=epochs,configs=states)
    (area/('rectangle-prepared.json' if rectangles else 'prepared.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(case,role,'prepared',n,len(values),flush=True)


def detached(case,role,area,name,rawfile,b):
    _,trust,_,wasm,reader,notes=config('go' if case=='large' else case)
    dates=caps.decode((area/'calendar').read_bytes())
    q=read_questions(codec.decode((area/'request').read_bytes()))
    header=caps.decode((area/(name+'.head')).read_bytes())
    magic,counts,streams=header[:3]
    require(len(header) in (3,4),'incorrect relay header')
    reverse=header[3] if len(header)==4 else False
    require(magic==b'ILreplay' and streams==1+int(role=='grouped'),'wrong native stream set')
    with ExitStack() as stack:
        opened=[]
        for j in range(streams):
            file=stack.enter_context((area/(name+f'-{j}.zst')).open('rb'))
            opened.append(stack.enter_context(zstandard.ZstdDecompressor().stream_reader(file,read_across_frames=True)))
        result,work=read(trust,role,dates,q,rawfile,reader,wasm,notes,opened,counts,b,reverse=reverse)
    return emit(result),work


def verify(case,role,rectangles=False):
    area=(HOME/case/role).resolve()
    data=json.loads((area/('rectangle-prepared.json' if rectangles else 'prepared.json')).read_bytes())
    _,rawfile,_,gold=inputs_for(case,role)
    store,_,_,wasm,reader,notes=config('go' if case=='large' else case)
    results={}
    for name,spec in data['configs'].items():
        with TemporaryDirectory() as folder:
            tmp=Path(folder)
            for v in (store/'trust',wasm,reader,notes):
                dest=tmp/v;dest.parent.mkdir(parents=True,exist_ok=True);dest.symlink_to(v.resolve())
            r=subprocess.run([sys.executable,ENTRY,case,role,'child','--area',area,'--name',name,
                              '--rawfile',rawfile.resolve(),'--capacity',str(spec['capacity'])],
                             cwd=tmp,capture_output=True,check=False)
            if r.returncode:raise RuntimeError(r.stderr.decode())
            assert r.stdout==gold.read_bytes()
            results[name]=json.loads(r.stderr)
    (area/('rectangle-checked.json' if rectangles else 'checked.json')).write_text(json.dumps(results,sort_keys=True,indent=2)+'\n')
    print(case,role,[(k,v['first']['relayed']) for k,v in results.items()])


def negative():
    v=[b'c',b'a',b'b',b'd'];order=[1,2,0,3]
    def test(packet,cap=1):
        relay=Relay(BytesIO(packet),cap,lambda x:x,max_row=10)
        actual=list(relay.ordered(v))
        assert relay.complete and actual==sorted(v)
    full=build(v,order,set(order));test(full)
    literal=build(v,order,{3});test(literal)
    fresh=literal.replace(b'b',b'z',1)
    for broken,b in ((full,0),(full[:-1],1),(full+b'x',1),(fresh,1),(literal.replace(b'c',b'b',1),1)):
        try:test(broken,b)
        except ValueError:pass
        else:raise AssertionError('invalid external schedule accepted')
    print('five invalid schedules rejected')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'));p.add_argument('role',choices=('ordinary','grouped'))
    p.add_argument('action',choices=('prepare','verify','child','negative'))
    p.add_argument('--area',type=Path);p.add_argument('--name');p.add_argument('--rawfile',type=Path);p.add_argument('--capacity',type=int)
    p.add_argument('--rectangles',action='store_true')
    a=p.parse_args()
    if a.action=='prepare':materialize(a.case,a.role,a.rectangles)
    elif a.action=='verify':verify(a.case,a.role,a.rectangles)
    elif a.action=='child':
        answer,stats=detached(a.case,a.role,a.area,a.name,a.rawfile,a.capacity)
        sys.stdout.buffer.write(answer);print(json.dumps(stats),file=sys.stderr)
    else:negative()
