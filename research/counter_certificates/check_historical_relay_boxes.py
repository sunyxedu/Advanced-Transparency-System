"""Reopen catalogue advice for old signed history; the verifier sees only the requested raw and box streams."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from tempfile import NamedTemporaryFile,TemporaryDirectory
from time import perf_counter
import zstandard

from check_interleaved_native import emit,inputs_for
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from historical_relay_boxes import BoxRelay,Catalogue,IdRelay,IndexFile,rectangle_tapes
from interleaved_native_source import ordering,read,secondary_tape
from remote_native_residual import named,key_route
from shared_window_genesis import public_request
from shared_window_service import read_questions
import shared_window_codec as codec

ROOT=Path('tmp/interleaved-native-2026-11-23')
HERE=Path(__file__).resolve()


def save(path,data):
    with NamedTemporaryFile(dir=path.parent,delete=False) as f:
        temp=Path(f.name)
        try:
            f.write(data);f.flush();temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def publish(rows,key):
    book=Catalogue(explicit=True)
    m=1
    while m<=len(rows):
        book.publish(rows[:m],key)
        m*=2
    encoded=book.dump()
    return book,encoded


def generation(case,role):
    area=ROOT/case/role
    area.mkdir(parents=True,exist_ok=True)
    dates,raw,req,gold=inputs_for(case,role)
    save(area/'calendar',caps.encode(dates));save(area/'request',req.read_bytes());save(area/'expected',gold.read_bytes())
    asks=read_questions(codec.decode(req.read_bytes()))
    _,issued,n=public_request(dates,asks);epochs=sorted(issued) or [0]
    source=obtain('go' if case=='large' else case,n)
    grouped=role=='grouped';base_key=ordering(grouped,False)
    rows=[named(k,i)+TreeHash.leaf(v) for i,(v,names) in enumerate(zip(source.raw[:n],source.labels[:n],strict=True))
          for k in sorted(set(names))]
    before=perf_counter()
    book,encoded=publish(rows,base_key)
    elapsed=perf_counter()-before
    save(area/'geometry.archive',encoded)
    archive=book.id_archive()
    save(area/'ordinals.archive',archive)
    report={}
    for cap in (0,8,64,256):
        reverse,width,boxes=book.select(rows,cap)
        flip,ordinal_message=IndexFile.get(BytesIO(archive),len(rows),cap)
        assert (flip,ordinal_message)==book.id_message(len(rows),cap) and flip==reverse
        ordinal_wire=zstandard.ZstdCompressor(level=22).compress(ordinal_message)
        save(area/f'ids{cap}.zst',ordinal_wire)
        key=ordering(grouped,reverse);order=sorted(range(len(rows)),key=lambda i:key(rows[i]))
        bounds,primary=rectangle_tapes(rows,order,base_key,width,boxes)
        tapes=[bounds,primary];counts=None
        if grouped:
            secondary,counts=secondary_tape(rows,order,dates,epochs,source.trust.rules(),cap,'block',reverse)
            tapes.append(secondary)
        head=caps.encode([b'ILoldbox',reverse,counts])
        save(area/f'box{cap}.head',head)
        sizes=[]
        for j,tape in enumerate(tapes):
            obj=zstandard.ZstdCompressor(level=22).compress(tape)
            save(area/f'box{cap}-{j}.zst',obj)
            sizes.append(len(obj))
        report[str(cap)]=dict(width=width,boxes=len(boxes),relayed=width*len(boxes),reverse=reverse,streams=sizes,
                              ordinal_header=len(ordinal_wire),ordinal_extra=sum(sizes[1:])+len(ordinal_wire)+len(head),
                              extra=sum(sizes)+len(head),total=raw.stat().st_size+sum(sizes)+len(head))
    result=dict(n=n,emissions=len(rows),bytes=len(encoded),ordinal_archive_bytes=len(archive),
                ready=max(book.pages,default=0),build_seconds=elapsed,configs=report)
    save(area/'catalogue.json',(json.dumps(result,indent=2)+'\n').encode())
    print(case,role,len(encoded),elapsed,flush=True)


def child(case,role,area,source,cap,ids=False):
    _,trust,_,wasm,reader,go=config('go' if case=='large' else case)
    dates=caps.decode((area/'calendar').read_bytes())
    q=read_questions(codec.decode((area/'request').read_bytes()))
    tag,flip,counts=caps.decode((area/f'box{cap}.head').read_bytes())
    if tag!=b'ILoldbox':raise ValueError('wrong geometric response')
    with ExitStack() as stack:
        streams=[]
        for j in range(3 if role=='grouped' else 2):
            name=f'ids{cap}.zst' if ids and j==0 else f'box{cap}-{j}.zst'
            data=stack.enter_context((area/name).open('rb'))
            streams.append(stack.enter_context(zstandard.ZstdDecompressor().stream_reader(data,read_across_frames=True)))
        result,stats=read(trust,role,dates,q,source,reader,wasm,go,streams[1:],counts,cap,
                          box_header=streams[0],reverse=flip,explicit_ids=ids)
        return emit(result),stats


def verify(case,role,ids=False):
    area=(ROOT/case/role).resolve()
    _,raw,_,gold=inputs_for(case,role)
    store,_,_,wasm,reader,go=config('go' if case=='large' else case)
    results={}
    for cap in (0,8,64,256):
        with TemporaryDirectory() as folder:
            for v in (store/'trust',wasm,reader,go):
                dst=Path(folder)/v;dst.parent.mkdir(parents=True,exist_ok=True);dst.symlink_to(v.resolve())
            run=subprocess.run([sys.executable,HERE,'child',case,role,'--area',area,'--source',raw.resolve(),'--cap',str(cap),
                                *(['--ids'] if ids else [])],
                               cwd=folder,capture_output=True)
            if run.returncode:raise RuntimeError(run.stderr.decode())
            assert run.stdout==gold.read_bytes()
            results[cap]=json.loads(run.stderr)
    path=area/('ids-checked.json' if ids else 'catalogue-checked.json')
    path.write_text(json.dumps(results,indent=2)+'\n')
    print(case,role,[x['first']['relayed'] for x in results.values()])


def math():
    rng=Random(1708);rows=[named(bytes([65+rng.randrange(12)]),i)+sha256(str(i).encode()).digest() for i in range(67)]
    key=ordering(False,False);book,enc=publish(rows,key);checks=0
    restored=Catalogue.load(enc);encoded=BytesIO(book.id_archive())
    for n in range(1,len(rows)+1):
        for cap in (0,1,2,4,11,16,47,96):
            flip,w,boxes=restored.select(rows[:n],cap)
            target=ordering(False,flip)
            order=sorted(range(n),key=lambda i:target(rows[i]))
            a,b=rectangle_tapes(rows[:n],order,key,w,boxes)
            r=BoxRelay(BytesIO(a),BytesIO(b),key,target,flip,cap)
            assert list(r.ordered(rows[:n]))==[rows[i] for i in order] and r.stats()['relayed']==len(boxes)*w
            other,msg=IndexFile.get(encoded,n,cap)
            assert other==flip
            ids=IdRelay(BytesIO(msg),BytesIO(b),key,target,flip,cap)
            assert list(ids.ordered(rows[:n]))==[rows[i] for i in order]
            checks+=1
    # A release can serve the next dyadic horizon while its new schedule is being built.
    del book.pages[64]
    assert book.select(rows,13)[1]==8
    print(dict(history_capacity_pairs=checks,archive_bytes=len(enc)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','verify','child','math'))
    p.add_argument('case',nargs='?',choices=('go','sabre','large'))
    p.add_argument('role',nargs='?',choices=('ordinary','grouped'))
    p.add_argument('--area',type=Path);p.add_argument('--source',type=Path);p.add_argument('--cap',type=int)
    p.add_argument('--ids',action='store_true')
    a=p.parse_args()
    if a.action=='prepare':generation(a.case,a.role)
    elif a.action=='verify':verify(a.case,a.role,a.ids)
    elif a.action=='child':
        output,stats=child(a.case,a.role,a.area,a.source,a.cap,a.ids)
        sys.stdout.buffer.write(output);print(json.dumps(stats),file=sys.stderr)
    else:math()
