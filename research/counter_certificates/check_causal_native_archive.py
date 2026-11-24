"""Issue real native roots before the next raw interval and reopen their proofs without writer state."""

from base64 import b64decode,b64encode
from bisect import bisect_left
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import os
from struct import Struct
from subprocess import PIPE,Popen,run
import sys
from tempfile import TemporaryDirectory,mkdtemp
from time import perf_counter
from types import SimpleNamespace

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_version_page_service import CT_SIGNED,EARLY,GO_SIGNED,load
from check_vindex_batch_map import AREA as STOCK
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from live_vindex_release import LiveVIndex
from native_index_transition import group
from native_transition_transport import _History
from online_native_pages import LiveReader,OnlinePages
from online_slab_pages import SlabPages,SlabReader
from online_posting_sql import Store
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
from vindex_cold_windows import raw_signature,authenticate_raw
from vindex_external_audit import EMPTY,SourceValues,verify_lookup
from vindex_history import verify_positions


AREA=Path('tmp/causal-native-archive-2026-11-24')
LENGTH=Struct('>I')
FILES=('raw.frames','raw.offsets','raw.perfect','keys','values','pages','roots','postings.sqlite','claims')


def mapped(source,project,start,raw):
    events=defaultdict(list)
    for off in range(0,len(source),128):
        batch=source[off:off+128]
        labels=project(batch)
        require(len(labels)==len(batch),'approved source mapper skipped a row')
        for name,positions in group(start+off,labels).items():
            events[name].extend(positions)
        if raw is not None:
            for row in batch:
                raw.append_leaf(TreeHash.leaf(row))
    return events


def authority(case,dates):
    if case in ('go','go49152'):
        if case=='go':
            note,path=decode((GO_SIGNED/'whole-native-transitions'/'original-source').read_bytes())
            sig=[note,[path]]
        else:
            sig=raw_signature('go',json.loads((EARLY/case/'signed').read_bytes()))
        frames=json.loads((GO_SIGNED/'all-multi-responses.json').read_bytes())
        operator=GO_SIGNED/'all-multi-operator.pub'
        offline=GO_SIGNED/'offline-native'
    else:
        size=dates[-1]
        sig=raw_signature(case,json.loads((EARLY/f'{case}{size}'/'signed').read_bytes()))
        _,frames=decode((CT_SIGNED/case/'original-issuance.cbor').read_bytes())
        operator=CT_SIGNED/case/'operator.pub'
        offline=CT_SIGNED/'signed-scopes'
    held=[]
    for frame in frames:
        if frame['Size'] in dates:
            windows=frame['Windows']
            names={next(iter(windows))}
            names.update(next((k for k,v in windows.items() if bool(v['Pages'])==present),next(iter(windows)))
                         for present in (True,False))
            held.append([frame['Size'],{k:[b64decode(windows[k]['Keys']),[b64decode(p) for p in windows[k]['Pages'] or []]]
                                        for k in sorted(names)}])
    return sig,held,operator,offline


def build(case,where,slabs):
    _,dates,rows,_,_,signed_size,pins=load(case)
    _,trust,_,wasm,driver,_=config('go' if case in ('go','go49152') else 'sabre')
    sig,receipts,operator,offline=authority(case,dates)
    (where/'claims').write_bytes(encode([dates,sig,receipts]))
    stock=LiveVIndex()
    start=0
    attestations=0
    anchors=[]
    hash_work=[0,0]
    with ExitStack() as stack:
        output=(SlabPages if slabs else OnlinePages)(where)
        stack.callback(output.close)
        store=Store(where/'postings.sqlite',build=True)
        stack.callback(store.close)
        frames=stack.enter_context((where/'raw.frames').open('xb',buffering=0))
        disk=SourceValues(where)
        stack.callback(disk.close)
        project=stack.enter_context(policy(driver,wasm,trust.policy))
        stamp=perf_counter()
        for e,t in enumerate(dates,1):
            batch=rows[start:t]
            for row in batch:
                disk.append(frames.tell(),TreeHash.leaf(row))
                frames.write(LENGTH.pack(len(row))+row)
            events=mapped(batch,project,start,None)
            updates=store.publish(start,t,events)
            root=stock.publish(updates)
            require(root==pins[e],'live original publisher differs from independent stock release')
            hash_work[0]+=stock.stats['leaf_hashes']
            hash_work[1]+=stock.stats['fork_hashes']
            output.publish(root,stock.fetch)
            # Immediate current and previous point reads occur before installing the next raw interval.
            keys=[next(iter(events),b'~fixed'),b'!missing-causal-page!']
            reader=(SlabReader if slabs else LiveReader)(where,where,physical_block=4096)
            try:
                for idx in sorted({e,e//2}):
                    pin,points=reader.batch(idx,keys)
                    require(pin==pins[idx],'prior root changed after a later live release')
                    for k,(v,p,_) in zip(keys,points,strict=True):
                        verify_lookup(pin,k,v,p)
                        attestations+=1
            finally:
                reader.close()
            anchors.append([disk.root(),root])
            start=t
        writer_seconds=perf_counter()-stamp
        stats=dict(output.stats)
        if slabs:
            stats.update(output.arena.stats)
            stats['physical_class_counts']=output.arena.count
            stats['physical_class_capacities']=output.arena.sizes
        reserved=output.end
        live_sites=len(output.live)
        clusters=len(output.groups)
    info=dict(case=case,source_size=signed_size,raw_rows=len(rows),epochs=len(dates),map_versions=stats['versions'],
              per_release_immediate_point_checks=attestations,writer=stats,complete_build_seconds=writer_seconds,
              map_reserved_bytes=reserved,final_sites=live_sites,live_clusters=clusters,native_publisher_leaf_fork_hashes=hash_work,
              physical_files={k:(where/k).stat().st_size for k in files(where)},final_raw=anchors[-1][0].hex(),final_native=anchors[-1][1].hex())
    (where/'writer.json').write_text(json.dumps(info,indent=2)+'\n')
    return where,operator,offline


def detached(case,where,wasm,driver,policy_hash,external,manager,offline,operator):
    dates,signed,receipts=decode((where/'claims').read_bytes())
    require(sha256(wasm.read_bytes()).digest()==policy_hash,'different installed policy')
    raw=Directory(TreeHash,False)
    positions=defaultdict(list)
    true={}
    test_count=hits_count=0
    start=0
    with ExitStack() as stack:
        stock=stack.enter_context(Popen([manager,'stream'],stdin=PIPE,stdout=PIPE,text=True))
        stack.callback(stock.stdin.close)
        reference=_History(stock,False)
        store=Store(where/'postings.sqlite')
        stack.callback(store.close)
        disk=SourceValues(where,existing=True)
        stack.callback(disk.close)
        read_type=SlabReader if (where/'arena.meta').exists() else LiveReader
        reader=read_type(where,where,physical_block=4096)
        stack.callback(reader.close)
        require(reader.epochs==len(dates)+1,'unexpected unregistered archive releases')
        project=stack.enter_context(policy(driver,wasm,policy_hash))
        tape=stack.enter_context((where/'raw.frames').open('rb'))
        for e,t in enumerate(dates,1):
            require(start<t,'nonmonotone requested native release')
            rows=[]
            for _ in range(t-start):
                size=LENGTH.unpack(tape.read(4))[0]
                row=tape.read(size)
                require(len(row)==size,'missing original raw record')
                rows.append(row)
            events=mapped(rows,project,start,raw)
            original=reference.update(t,rows,events)
            for k,v in events.items():
                positions[k].extend(v)
            true[t]=raw.root(),original
            require(disk.subroot(0,t)==raw.root(),'archived raw prefix differs')
            names=[next(iter(events),b'!unseen!'),next(iter(positions),b'~unseen!'),b'!absent-in-live-check!']
            for idx in sorted({e,1+e//3}):
                time=dates[idx-1]
                root,proofs=reader.batch(idx,names)
                require(root==true[time][1],'different original historical dictionary')
                for k,(v,p,ticket) in zip(names,proofs,strict=True):
                    verify_lookup(root,k,v,p)
                    ps=positions.get(k,[])
                    for lo,hi,latest in ((0,time,True),(max(0,time-23),time,False),(time//2,time//2,False)):
                        opening=store.window(ticket,lo,hi,latest)
                        hits=verify_positions(v,0,time,lo,hi,latest,opening)
                        want=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                        require(list(hits)==(want[-1:] if latest else want),'detached reader missed original incidences')
                        for pos in hits:
                            cut=SimpleNamespace(n=time,subroot=disk.subroot)
                            verify_inclusion(time,pos,TreeHash.leaf(disk.rows(pos)),true[time][0],inclusion_path(cut,pos))
                        hits_count+=len(hits)
                        test_count+=1
            start=t
        require(not tape.read(1),'extra original rows after final release')
        origin='go' if case in ('go','go49152') else case
        signed_size=authenticate_raw(origin,start,raw.root(),signed,external)
        views=[]
        pins=[]
        for t,items in receipts:
            e=dates.index(t)+1
            names=list(items)
            root,answers=reader.batch(e,[name.encode() for name in names])
            scope=dict(Size=t,Raw=true[t][0].hex(),Map=root.hex())
            windows={}
            for k,(v,p,_) in zip(names,answers,strict=True):
                body,pages=items[k]
                head,tail=body.split(b'\n\n',1)
                fields=[head.splitlines()[0],b'proof '+b64encode(p) if p else b'proof']
                if v:
                    fields.append(k.encode()+b' '+b64encode(v))
                checked=b'\n'.join(fields)+b'\n\n'+tail
                require(checked==body,'different original signed point response')
                windows[k]=dict(Keys=b64encode(checked).decode(),Pages=[b64encode(x).decode() for x in pages])
            views.append(dict(**scope,Windows=windows))
            pins.append(scope)
        with TemporaryDirectory() as d:
            p=Path(d)/'pins'
            p.write_text(json.dumps(pins))
            args=[offline,operator,p]+([] if origin=='go' else [origin])
            counts=json.loads(run(args,input=json.dumps(views).encode(),capture_output=True,check=True).stdout)
    return dict(signed_size=signed_size,rows=start,keys=len(positions),complete_window_checks=test_count,archive_access=dict(reader.stats),
                original_row_openings=hits_count,stock_signed_points_pages_continuations=counts,final_native=true[start][1].hex())


def files(where):
    extra=['arena.meta','arena.lock',*[p.name for p in sorted(where.glob('slab-*'))]] if (where/'arena.meta').exists() else []
    return [*FILES,*extra]


def assay(case,slabs=False):
    dest=AREA/(case+'-slabs' if slabs else case)
    dest.mkdir(parents=True,exist_ok=True)
    path,operator,offline=build(case,Path(mkdtemp(prefix='run-',dir=dest)),slabs)
    _,trust,_,wasm,driver,note=config('go' if case in ('go','go49152') else 'sabre')
    public=[wasm.resolve(),driver.resolve(),trust.policy.hex(),note.resolve(),(STOCK/'stock-map').resolve(),offline.resolve(),operator.resolve()]
    with TemporaryDirectory() as temporary:
        d=Path(temporary)
        for name in files(path):
            (d/name).symlink_to((path/name).resolve())
        # Only this read-only bundle and installed public verifiers enter the independent receiver.
        start=perf_counter()
        got=run([sys.executable,Path(__file__).resolve(),'read',case,d,*public],cwd=d,capture_output=True)
        require(got.returncode==0,got.stderr.decode()[-1200:])
        validated=json.loads(got.stdout)
        validated['separate_process_seconds']=perf_counter()-start
    prior=json.loads((path/'writer.json').read_bytes())
    require(prior['source_size']==validated['signed_size'] and prior['final_native']==validated['final_native'],
            'independent online publication differs')
    (path/'report.json').write_text(json.dumps(dict(writer=prior,reader=validated),indent=2)+'\n')
    # A reader that pins this verified generation has a consistent multi-file archive.
    link=dest/('.'+path.name)
    link.symlink_to(path.name)
    os.replace(link,dest/'latest')
    print(case,prior['map_versions'],prior['map_reserved_bytes'],validated,flush=True)


if __name__=='__main__':
    if sys.argv[1:2]==['read']:
        case,path,wasm,driver,policy_hash,note,stock,offline,operator=sys.argv[2:]
        print(json.dumps(detached(case,Path(path),Path(wasm),Path(driver),bytes.fromhex(policy_hash),note,stock,offline,operator)))
    else:
        assay(sys.argv[1],slabs='--slabs' in sys.argv[2:])
