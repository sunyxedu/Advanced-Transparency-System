"""Prepare genuine signed original rows and compare stateless native map transitions on VIndex v1."""

from bisect import bisect_right
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import copyfile,which
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter,process_time

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
from vindex_external_audit import EMPTY,ExternalAudit
from vindex_history import fold,leaf
from vindex_signed_extension import AREA as SOURCE,CUTS,signed_corpus
import vindex_batch_map as transition


AREA=Path('tmp/vindex-stateless-map-2026-11-24')


def derive(events,cuts):
    rows=[[] for _ in cuts]
    for key,positions in sorted(events.items()):
        peaks=[]
        previous=None
        last_epoch=-1
        for j,p in enumerate(positions):
            require(j==0 or p>positions[j-1],'duplicate or unordered approved occurrence')
            epoch=bisect_right(cuts,p)
            if epoch!=last_epoch and last_epoch>=0:
                root=fold(peaks)
                rows[last_epoch].append((key,previous,root))
                previous=root
            value=leaf(p)
            count=j
            while count&1:
                value=TreeHash.join(peaks.pop(),value)
                count>>=1
            peaks.append(value)
            last_epoch=epoch
        if last_epoch>=0:
            rows[last_epoch].append((key,previous,fold(peaks)))
    return rows


def prepare():
    AREA.mkdir(parents=True,exist_ok=True)
    start=perf_counter()
    rows,raw,_,_,provenance=signed_corpus()
    raw_seconds=perf_counter()-start
    _,trust,_,wasm,driver,_=config('go')
    require(sha256(wasm.read_bytes()).digest()==trust.policy,'wrong installed source program')
    saved,cache=caps.decode((SOURCE/'mapped.cbor').read_bytes())
    require(saved==[raw.root(),trust.policy],'different previous authorized source')
    start=perf_counter()
    events={}
    with policy(driver,wasm,trust.policy) as project:
        for i in range(0,len(rows),128):
            group=rows[i:i+128]
            labels=project(group)
            require(len(labels)==len(group),'incomplete live original mapper replay')
            for p,names in enumerate(labels,i):
                for name in set(names):
                    events.setdefault(name,[]).append(p)
    require(events==cache,'new continuous original mapper disagrees with the retained projection')
    mapping_seconds=perf_counter()-start
    del cache
    updates=derive(events,CUTS)
    refs=json.loads((SOURCE/'all-multi-independent.json').read_bytes())
    db=ExternalAudit(AREA/'native')
    original=EMPTY
    frames=[]
    try:
        stream=((k,bisect_right(CUTS,p)+1,p) for k,ps in sorted(events.items()) for p in ps)
        db.build(stream,len(CUTS))
        require(db.root(0)[1]==EMPTY,'different audited VIndex genesis')
        for i,(n,changed,item) in enumerate(zip(CUTS,updates,refs,strict=True),1):
            current=db.root(i)[1]
            require(item['size']==n and current.hex()==item['map'],'independent native history or date changed')
            frames.append([CUTS[i-2] if i>1 else 0,n,original,current,changed])
            original=current
    finally:
        db.close()
    with TemporaryDirectory() as td:
        temporary=Path(td)
        pins=temporary/'verified.json'
        pins.write_text(json.dumps([dict(Size=n,Raw=raw.at(n).root.hex(),Map=x['map']) for n,x in zip(CUTS,refs,strict=True)]))
        with (SOURCE/'all-multi-responses.json').open('rb') as data:
            result=run([(SOURCE/'offline-native').resolve(),(SOURCE/'all-multi-operator.pub').resolve(),pins],
                       stdin=data,capture_output=True,cwd=temporary,check=True)
    tape=caps.encode(frames)
    (AREA/'epochs.cbor').write_bytes(tape)
    info=dict(cuts=CUTS,keys=len(events),occurrences=sum(map(len,events.values())),changed_per_frame=list(map(len,updates)),
              changes_sha256=sha256(tape).hexdigest(),raw_cache_seconds=raw_seconds,approved_mapper_seconds=mapping_seconds,
              policy=trust.policy.hex(),signed_size=provenance['signed_size'],signed_raw_root=provenance['signed_rfc_root'],
              final_local_map=original.hex(),native_output_check=result.stdout.decode().strip())
    (AREA/'prepared.json').write_text(json.dumps(info,indent=2)+'\n')
    print(info,flush=True)


def build_stock():
    goarea=AREA/'stock-go'
    goarea.mkdir(exist_ok=True)
    for name in ('go.mod','go.sum'):
        copyfile(SOURCE/'upstream-build'/name,goarea/name)
    copyfile(Path(__file__).with_name('vindex_batch_map_oracle.go.in'),goarea/'main.go')
    tool=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    go=tool if tool.exists() else which('go')
    binary=(AREA/'stock-map').resolve()
    run([go,'build','-mod=readonly','-o',binary,'.'],cwd=goarea,env=dict(os.environ,GOPROXY='off',GOTOOLCHAIN='local'),check=True)
    return binary


def oracle():
    binary=build_stock()
    frames=caps.decode((AREA/'epochs.cbor').read_bytes())
    samples=[]
    for _,end,old,new,changes in frames:
        samples.append(dict(End=end,Old=old.hex(),New=new.hex(),Changes=[
            dict(Key=k.decode('ascii'),Old=v.hex() if v is not None else None,New=w.hex()) for k,v,w in changes]))
    proofdir=AREA/'stock'
    proofdir.mkdir(exist_ok=True)
    p=run([binary,proofdir],input=json.dumps(samples,separators=(',',':')).encode(),capture_output=True)
    require(p.returncode==0,p.stderr.decode(errors='replace'))
    result=[json.loads(row) for row in p.stdout.splitlines()]
    require(len(result)==len(frames),'truncated stock point proofs')
    (AREA/'stock.json').write_text(json.dumps(result,indent=2)+'\n')
    print([(x['size'],x['keys'],x['same_bytes'],x['rolling_bytes']) for x in result],flush=True)


def framed_points(path):
    with path.open('rb') as f:
        while length:=f.read(4):
            require(len(length)==4,'truncated point length')
            size=int.from_bytes(length,'big')
            p=f.read(size)
            require(len(p)==size,'truncated native point')
            yield p


def compare():
    import zstandard
    codec=zstandard.ZstdCompressor(level=3)
    saved=json.loads((AREA/'prepared.json').read_bytes())
    tape=(AREA/'epochs.cbor').read_bytes()
    require(sha256(tape).hexdigest()==saved['changes_sha256'],'different checked original source input')
    frames=caps.decode(tape)
    expected=json.loads((AREA/'stock.json').read_bytes())
    index=ExternalAudit(AREA/'native',existing=True)
    totals=[]
    memo={}
    try:
        for j,(old_size,n,old,new,changes) in enumerate(frames):
            idx,actual=index.root(j)
            require(actual==old and index.root(j+1)[1]==new and expected[j]['root']==new.hex(),'invalid original frame')
            view=transition.DiskView(index,idx)
            tic=process_time()
            blind=transition.cut(view,changes)
            blind_time=process_time()-tic
            tic=process_time()
            ready=transition.Prepared(view,memo)
            prep=process_time()-tic
            options={'blind':blind,'prefix':ready.prove(changes),'whole':ready.whole(changes)}
            require(len(options['prefix'])<=len(blind),'prefix guard plan costs more than blind traversal')
            pointfile=AREA/'stock'/f'frame-{j}.same'
            serialfile=AREA/'stock'/f'frame-{j}.rolling'
            tic=process_time()
            union=transition.from_lookups(old,changes,framed_points(pointfile))
            from_native=process_time()-tic
            require(union==blind,'stock lookup paths did not reconstruct the same original cut')
            rolling=old
            tic=process_time()
            for (key,prior,update),p in zip(changes,framed_points(serialfile),strict=True):
                rolling=transition.point_apply(rolling,key,prior,update,p)
            rolling_time=process_time()-tic
            require(rolling==new,'rolling sequence of genuine original point proofs gave a different new root')
            stats={}
            folder=AREA/f'frame-{j}'
            folder.mkdir(exist_ok=True)
            for name,proof in options.items():
                (folder/name).write_bytes(proof)
                tic=process_time()
                require(transition.apply(old,changes,proof)==new,'different complete VIndex map transition')
                verified=process_time()-tic
                stats[name]=dict(bytes=len(proof),zstd=len(codec.compress(proof)),verify_cpu=verified,
                                 sha256=sha256(proof).hexdigest())
            for name,path,cpu in [('stock-same',pointfile,from_native),('stock-rolling',serialfile,rolling_time)]:
                data=path.read_bytes()
                stats[name]=dict(bytes=len(data),zstd=len(codec.compress(data)),verify_cpu=cpu,sha256=sha256(data).hexdigest())
            common=caps.encode(changes)
            totals.append(dict(old_size=old_size,size=n,old=old.hex(),new=new.hex(),keys=len(changes),
                born=sum(v is None for _,v,_ in changes),changes_bytes=len(common),changes_zstd=len(codec.compress(common)),
                resident_predict_ns=expected[j]['predict_ns'],resident_apply_ns=expected[j]['bulk_set_snap_ns'],
                blind_produce_cpu=blind_time,prepare_new_subtrees_cpu=prep,prepared_history_nodes=len(memo),maps=stats))
            print(j,n,[(name,x['bytes'],x['zstd']) for name,x in stats.items()],flush=True)
    finally:
        index.close()
    (AREA/'compared.json').write_text(json.dumps(totals,indent=2)+'\n')


if __name__=='__main__':
    import sys
    if sys.argv[1]=='prepare':
        prepare()
    elif sys.argv[1]=='oracle':
        oracle()
    elif sys.argv[1]=='compare':
        compare()
    elif sys.argv[1]=='build':
        build_stock()
