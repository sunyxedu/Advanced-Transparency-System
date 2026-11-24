"""Compare historic native index page I/O under old signed log roots, exact point bytes and matched payloads."""

import argparse
from base64 import b64decode,b64encode
from bisect import bisect_left
from collections import Counter,defaultdict
import json
from pathlib import Path
from random import Random
from struct import pack as struct_pack
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter,process_time
from types import SimpleNamespace

from check_counted_posting_format import source as verified_source
from check_ct_native_transitions import AREA as CT_SIGNED
from check_named_prefix_patricia import inputs
from check_vindex_external_audit import AREA as EARLY
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode
from native_history_exits import Exits,ExitReader,PlacedReader,EXIT
from native_version_pages import Versions,Reader,ROW,layer_partition,pack
from native_version_pointer_control import PointerReader,pack as pointer_pack
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path,verify_inclusion
from vindex_external_audit import EMPTY,ExternalAudit,SourceValues,verify_lookup
from vindex_history import verify_positions
from vindex_signed_extension import AREA as GO_SIGNED


AREA=Path('tmp/native-history-page-layout-2026-11-24')


def load(case):
    if case=='go49152':
        rows,labels,_,sample,_,_=inputs('go',49152)
        posts=defaultdict(list)
        for p,ks in enumerate(labels):
            for k in set(ks):
                posts[k].append(p)
        raw,size=sample.tree,sample.signed_size
        loc=EARLY/case/'dated'
        dates=json.loads((loc.parent/'calendar').read_bytes())
    else:
        _,posts,_,size,rows,raw,dates,loc=verified_source(case)
    if case=='go':
        refs=json.loads((GO_SIGNED/'all-multi-independent.json').read_bytes())
        roots=[bytes.fromhex(ref['map']) for ref in refs]
    else:
        refs=[json.loads(s) for s in (loc.parent/'upstream.jsonl').read_bytes().splitlines()]
        require([r['End'] for r in refs]==[0,*dates],'different stock native calendar')
        roots=[bytes.fromhex(r['Map']) for r in refs[1:]]
        require(all(raw.at(r['End']).root.hex()==r['Raw'] for r in refs),'stock input differs from signed original')
    return loc,dates,rows,raw,posts,size,[EMPTY,*roots]


def batches(dates,posts,seed):
    rng=Random(seed)
    live=sorted((ps[0],k) for k,ps in posts.items())
    frequent=sorted(posts,key=lambda k:(-len(posts[k]),k))[:42]
    out=[]
    for e,t in enumerate(dates,1):
        count=bisect_left(live,(t,b''))
        if not count:
            continue
        for _ in range(max(1,256//len(dates))):
            random=lambda:live[rng.randrange(count)][1]
            out.append((e,[random()]))
            keys=[random() for _ in range(5)]+[rng.choice(frequent),b'!!absent-layout!!',random()[:20]+b'~']
            out.append((e,sorted(set(keys))))
    return out


def raw_archive(case,path,original,rows):
    if case!='go':
        return original.parent
    dest=path/'original-source'
    dest.mkdir(exist_ok=True)
    with (dest/'raw.frames').open('wb') as stream:
        archive=SourceValues(dest)
        try:
            for data in rows:
                archive.append(stream.tell(),TreeHash.leaf(data))
                stream.write(struct_pack('>I',len(data))+data)
        finally:
            archive.close()
    return dest


def verify_service(case,reader,db,dates,pins,rows,raw,posts,raw_dir):
    strong=sorted(posts,key=lambda k:(-len(posts[k]),k))
    names=[strong[0],strong[len(strong)//2],strong[-1],b'!!absent-layout!!']
    source=SourceValues(raw_dir,existing=True)
    windows=answers=0
    try:
        for e,t in enumerate(dates,1):
            root,results=reader.batch(e,names)
            require(root==pins[e],'old native map differs')
            for k,(value,proof,ticket) in zip(names,results,strict=True):
                verify_lookup(root,k,value,proof)
                ps=posts.get(k,[])
                for lo,hi,latest in [(0,t,True),(max(0,t-37),t,False),(t//3,t//3,False)]:
                    w=db.window(ticket,lo,hi,latest)
                    hits=verify_positions(value,0,t,lo,hi,latest,w)
                    expected=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                    require(list(hits)==(expected[-1:] if latest else expected),'incomplete original-key window')
                    for p in hits:
                        body=source.rows(p)
                        require(body==rows[p],'wrong original raw record')
                        cut=SimpleNamespace(n=t,subroot=source.subroot)
                        verify_inclusion(t,p,TreeHash.leaf(body),raw.at(t).root,inclusion_path(cut,p))
                    answers+=len(hits)
                    windows+=1
    finally:
        source.close()
    # Replace the point stanza in genuine complete upstream responses, keep their signatures, path and pages.
    if case in ('go','go49152'):
        frames=json.loads((GO_SIGNED/'all-multi-responses.json').read_bytes())
        pub=GO_SIGNED/'all-multi-operator.pub'
        binary=GO_SIGNED/'offline-native'
        args=[]
    else:
        _,frames=decode((CT_SIGNED/case/'original-issuance.cbor').read_bytes())
        pub=CT_SIGNED/case/'operator.pub'
        binary=CT_SIGNED/'signed-scopes'
        args=[case]
    calendar={n:i for i,n in enumerate(dates,1)}
    kept=[]
    expected=[]
    point_count=0
    for frame in frames:
        t=frame['Size']
        if t not in calendar:
            continue
        e=calendar[t]
        targets=list(frame['Windows'])
        named=[k.encode() for k in targets]
        root,results=reader.batch(e,named)
        require(root==pins[e] and frame['Map']==root.hex() and frame['Raw']==raw.at(t).root.hex(),'different stock release')
        for k,(v,proof,_) in zip(targets,results,strict=True):
            obj=frame['Windows'][k]
            data=b64decode(obj['Keys'],validate=True)
            header,tail=data.split(b'\n\n',1)
            original=header.splitlines()
            body=[original[0],b'proof '+b64encode(proof) if proof else b'proof']
            if v is not None:
                body.append(k.encode()+b' '+b64encode(v))
            rebuilt=b'\n'.join(body)+b'\n\n'+tail
            require(rebuilt==data,'byte-different stock key response generated')
            obj['Keys']=b64encode(rebuilt).decode()
            point_count+=1
        kept.append(dict(Size=t,Map=root.hex(),Raw=frame['Raw'],Windows=frame['Windows']))
        expected.append(dict(Size=t,Map=root.hex(),Raw=frame['Raw']))
    require(kept,'no original issuer receipts checked')
    with TemporaryDirectory() as d:
        scope=Path(d)/'pins'
        scope.write_text(json.dumps(expected))
        got=run([binary.resolve(),pub.resolve(),scope,*args],input=json.dumps(kept).encode(),capture_output=True,check=True,cwd=d)
    stock=json.loads(got.stdout)
    require(stock[0]==point_count,'wrong original signed point verdicts')
    return dict(windows=windows,position_proofs=answers,stock_signed_points_pages_continuations=stock)


def run_case(case,capacity,spatial,mu):
    work=AREA/f'{case}-{capacity}-{spatial}-{mu}'
    work.mkdir(parents=True,exist_ok=True)
    loc,dates,rows,raw,posts,signed_size,pins=load(case)
    h=Versions(loc)
    exits=Exits(h)
    db=ExternalAudit(loc,existing=True)
    raw_dir=raw_archive(case,work,loc,rows)
    require([h.rows[x][-1] if x else EMPTY for x in h.roots]==pins,'archive differs from original native snapshots')
    training=batches(dates,posts,889)
    test=batches(dates,posts,9217)
    visits=h.workload(training)
    test_visits=h.workload(test)
    keys=sum(len(ks) for _,ks in test)
    gold=[]
    for t,ks in test:
        answers=[db.lookup(t,k) for k in ks]
        for k,(val,point,_) in zip(ks,answers,strict=True):
            verify_lookup(pins[t],k,val,point)
        gold.append(answers)
    spatial_time={}
    tariff=Counter({arc:w*EXIT.size for arc,w in exits.arcs.items()})
    tariff.update({arc:mu*w for arc,w in visits.items()})
    def select(label,weights,stub):
        start=perf_counter()
        part,_=h.tree.partition(weights,spatial,row=ROW.size,digest=stub,entry=0)
        spatial_time[label]=perf_counter()-start
        return part
    exact=select('actual_edges',tariff,EXIT.size)
    static=select('final_edges',h.tree.spread(tariff),EXIT.size)
    lite=select('compulsory_only',{arc:w*EXIT.size for arc,w in exits.arcs.items()},EXIT.size)
    shifted=Counter(exits.placed_prices)
    shifted.update({arc:mu*w for arc,w in visits.items()})
    placed=select('placed_hashes',shifted,EXIT.size)
    band=layer_partition(h.tree,spatial-16)
    result={}
    def measure(label,layout,kind,*,page_limit=None,aligned=None,**kw):
        path=work/label
        start=perf_counter()
        limit=capacity if page_limit is None else page_limit
        if kind in ('exits','placed'):
            if kind=='placed':
                kw['place_hashes']=True
            disk=exits.pack(layout,limit,path,**kw)
            read=PlacedReader if kind=='placed' else ExitReader
        elif kind=='inline':
            disk=pack(h,layout,capacity,path,**kw)
            read=Reader
        else:
            disk=pointer_pack(h,layout,capacity,path,**kw)
            read=PointerReader
        build=perf_counter()-start
        reader=read(path,loc) if aligned is None else read(path,loc,physical_block=aligned)
        cpu=process_time()
        for (e,ks),wanted in zip(test,gold,strict=True):
            native,got=reader.batch(e,ks)
            require(native==pins[e] and got==wanted,'archive changed a historic point result')
        cpu=process_time()-cpu
        stats=dict(reader.stats)
        expected=len(test)+sum(w for (a,b),w in test_visits.items() if layout[a]!=layout[b])
        if kind in ('inline','exits','placed'):
            require(stats['logical_pages']==expected,'historical batch transfer count differs from the path-union cost')
        if kw.get('block'):
            reader.stats.clear()
            for ep,ks in training:
                reader.batch(ep,ks)
            measured=disk['bytes']+mu*reader.stats['pages_calls']
            require(measured==disk['shelf']['training_objective'],'aligned physical reads differ from the exact training fee')
        extra=verify_service(case,reader,db,dates,pins,rows,raw,posts,raw_dir) if label in ('old-edges','placed-hashes') else None
        reader.close()
        result[label]=dict(archive=disk,heldout=stats,read_cpu=cpu,physical_build_seconds=build,semantic=extra)
        print(case,label,disk['bytes'],stats['pages_calls'],stats['aligned_page_blocks'],round(cpu,3),flush=True)
    try:
        measure('old-edges',exact,'exits')
        measure('placed-hashes',placed,'placed')
        measure('placed-on-old-edges',exact,'placed')
        measure('aligned-shelves',placed,'placed',page_limit=capacity//2,aligned=capacity,block=capacity,batches=training,fee=mu)
        measure('aligned-next-fit',placed,'placed',page_limit=capacity//2,aligned=capacity,block=capacity,batches=training,fee=mu,shelf_greedy=True)
        measure('old-edges-greedy',exact,'exits',greedy=True)
        measure('final-edges',static,'exits')
        measure('compulsory-only',lite,'exits')
        measure('bands',band,'exits')
        measure('inline',exact,'inline')
        for name,order,boundary in [('by-native-id','native',False),('by-chronology','chronological',False),
                    ('cluster-site','cluster-site',False),('cluster-clock','cluster-clock',False),
                    ('cluster-clock-with-boundaries','cluster-clock',True)]:
            measure(name,exact,'flat',order=order,boundary=boundary)
    finally:
        db.close()
    shared={name:(loc/name).stat().st_size for name in ('keys','values','positions','perfect')}
    shared.update({name:(raw_dir/name).stat().st_size for name in ('raw.frames','raw.offsets','raw.perfect')})
    report=dict(case=case,pinned_source_size=signed_size,indexed=len(rows),cuts=len(dates),sites=len(h.tree.children),
                versions=len(h.rows)-1,training_batches=len(training),heldout_batches=len(test),heldout_keys=keys,
                page_budget=capacity,live_snapshot_limit=spatial,visit_price=mu,shared_files=shared,
                original_nodes=(loc/'nodes').stat().st_size,spatial_seconds=spatial_time,layouts=result,
                scope='Independent source signature + approved mapper replay. Complete signed VIndex outputs use a local registered issuer. Cold per-batch archive buffers with ordinary OS page caching; aligned-block counts concern private map data, terminal and root metadata billed separately.')
    (work/'report.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('case',choices=('go','go49152','sabre','argon'))
    parser.add_argument('--capacity',type=int,default=4096)
    parser.add_argument('--spatial',type=int,default=1024)
    parser.add_argument('--price',type=int,default=256)
    args=parser.parse_args()
    run_case(args.case,args.capacity,args.spatial,args.price)
