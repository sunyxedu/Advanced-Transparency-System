"""Compare client-aided proof delivery at genuine old Go and CT index roots, with no private fork digests."""

from base64 import b64encode
from bisect import bisect_left
from collections import Counter
import json
import os
from pathlib import Path
from random import Random
from struct import Struct
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter,process_time

import zstandard

from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_version_page_service import load
from external_prefix_caps import encode,decode
from native_mpt_projection import Original,verify
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path,verify_inclusion
from ct_cold_disclosure import TreeHash
from vindex_cold_windows import authenticate_raw
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive,_Sections,_rank,_write,write_common,write_map
from vindex_external_audit import U64,verify_lookup
from vindex_history import HEADER,Opening,verify_positions


AREA=Path('tmp/native-client-projections-2026-11-24')
CODEC=zstandard.ZstdCompressor(level=3)


class Issued:
    """During compilation the actual publisher has all current native nodes."""
    def __init__(self,plan):
        self.plan=plan
        self.j=plan.branch_rows
        self.meta=self

    def rank(self,table,i):
        assert table=='branch_sites'
        return self.plan.site_of[i]+1

    def number(self,table,i):
        assert table=='bits'
        return self.plan.splits[i]

    def _root_id(self,e):
        return self.plan.root_ids[e]-1

    def _children(self,i):
        return self.plan.pairs[i]


def compile_bank(plan,budget,where):
    writer=Issued(plan)
    counts=Counter()
    eligible=bytearray(plan.branch_rows)
    with (where/'sides').open('wb') as stream,(where/'dates').open('wb') as index:
        index.write(U64.pack(0))
        for e in range(plan.epochs+1):
            tree=Original(writer,e)
            for i,site in enumerate(tree.ids):
                if i and site<plan.branch_rows and tree.tree.mass[i]<=budget:
                    eligible[site]=1
            levels=tree.checks(budget,plan.hashes.__getitem__)
            counts['scanned_native_nodes']+=len(tree.ids)
            counts['stored_check_words']+=sum(map(len,levels))
            counts['digest_vector_terms']+=sum(len(v)*len(tree.tree.layers[j]) for j,v in enumerate(levels,1))
            data=encode([b''.join(values) for values in levels])
            stream.write(data)
            index.write(U64.pack(stream.tell()))
    counts['physical_check_archive']=(where/'sides').stat().st_size+(where/'dates').stat().st_size
    selected=[i for i,v in enumerate(eligible) if v]
    _write(where/'small-native',b'VIsmall1',[budget,plan.identity],{
        'mask':_rank(eligible),'hashes':(b''.join(plan.hashes[i] for i in selected),[])})
    counts['threshold_native_words']=len(selected)
    counts['threshold_native_bytes']=(where/'small-native').stat().st_size
    return counts


def read_bank(where,e):
    with (where/'dates').open('rb') as index,(where/'sides').open('rb') as stream:
        index.seek(8*e)
        a,z=Struct('>QQ').unpack(index.read(16))
        stream.seek(a)
        rows=decode(stream.read(z-a))
    require(all(type(x) is bytes and len(x)%32==0 for x in rows),'broken old check archive')
    return [tuple(row[i:i+32] for i in range(0,len(row),32)) for row in rows]


def panels(tree,limit,extra):
    names={i:tree.leaf(i)[0] for i,b in enumerate(tree.bits) if b is None}
    occupied=tree.coverage(extra)
    if not names:
        return {'empty':extra}
    tree_shape=tree.tree
    available=[i for i in names if i not in occupied]
    rng=Random(len(names)+37)
    rng.shuffle(available)
    take=min(limit,len(available))
    def set_for(holes):
        return sorted(set(extra).union(v for i,v in names.items() if i not in holes))
    regions=sorted((tree_shape.mass[i],i) for i in range(len(tree.ids)) if i not in occupied and tree_shape.mass[i]<=take)
    def subtree(i):
        return {j for j in range(i,tree_shape.end[i]) if j in names}
    largest=subtree(regions[-1][1]) if regions else set()
    pairs=set()
    for size,i in regions:
        if size==2 and len(pairs)+2<=take:
            pairs.update(subtree(i))
    return dict(large_hidden=set_for(largest),cherries=set_for(pairs),scattered=set_for(set(available[:take])),
                sparse=sorted(set(extra).union(names[i] for i in available[:4])))


def check_official(origin,work,operator,offline,t,rawroot,root,result,tests):
    windows={}
    for k,body,pages in tests:
        v,p=result.lookup(k,wire=True)
        verify_lookup(root,k,v,p)
        tail=body.split(b'\n\n',1)[1]
        fields=[b'c2sp.org/tlog-vindex-keys@v1',b'proof '+b64encode(p) if p else b'proof']
        if v:
            fields.append(k+b' '+b64encode(v))
        rebuilt=b'\n'.join(fields)+b'\n\n'+tail
        require(rebuilt==body,'different upstream transfer from the decoded proof')
        windows[k.decode()]=dict(Keys=b64encode(rebuilt).decode(),Pages=[b64encode(x).decode() for x in pages])
    pin=dict(Size=t,Map=root.hex(),Raw=rawroot.hex())
    scope=work/'pins'
    scope.write_text(json.dumps([pin]))
    output=run([offline,operator,scope,*([] if origin=='go' else [origin])],
               input=json.dumps([dict(**pin,Windows=windows)]).encode(),capture_output=True,check=True)
    return json.loads(output.stdout)


def detached(packet,requests,origin,note,operator,offline):
    t,rawroot,signed,root,wire,certified,windows=decode(packet)
    result,metrics=verify(root,requests,wire)
    signed_size=authenticate_raw(origin,t,rawroot,signed,note)
    with TemporaryDirectory() as d:
        accepted=check_official(origin,Path(d),operator,offline,t,rawroot,root,result,certified)
    positions=0
    for k,lo,hi,latest,payload,records in windows:
        v=result.lookup(k)
        if payload is not None:
            before,middle,after,hidden,ops=payload
            opening=Opening(before,tuple(middle),after,tuple(hidden),ops)
        else:
            opening=None
        hits=verify_positions(v,0,t,lo,hi,latest,opening)
        require(list(hits)==[x[0] for x in records],'different disclosed original occurrences')
        for p,row,path in records:
            verify_inclusion(t,p,TreeHash.leaf(row),rawroot,tuple(path))
            positions+=1
    return dict(metrics,signed_size=signed_size,stock=accepted,windows=len(windows),raw_positions=positions)


def assay(case,budget):
    where=AREA/f'{case}-{budget}'
    where.mkdir(parents=True,exist_ok=True)
    source,dates,rows,raw,posts,signed_size,pins=load(case)
    plan=NativePlan(source)
    require(plan.roots==pins,'independent original source/root mismatch')
    write_common(plan,where/'common')
    write_map(plan,where/'rank-local-derived','rank-local',leaf_hashes=False,proper_hashes=False)
    # All alternatives pay the same extraction cost for an unrequested primitive leaf.
    proper=where/'all-proper'
    proper.mkdir(exist_ok=True)
    (proper/'common').write_bytes((where/'common').read_bytes())
    write_map(plan,proper/'rank-local-derived','rank-local',leaf_hashes=False)
    prefix=perf_counter()
    cost=compile_bank(plan,budget,where)
    cost['bulk_seconds']=perf_counter()-prefix
    del plan
    registered,receipts,pub,offline=authority(case,dates)
    pkg=dict(receipts)[dates[-1]]
    extra=[k.encode() for k in pkg]
    # Request one real recent original record at the signed final issue as well.
    frequent=max((k for k,ps in posts.items() if ps[-1]>=dates[-1]//2),key=lambda k:len(posts[k]))
    extra=sorted(set([*extra,frequent,b'!!unregistered:numeric-window!!']))
    nohash=Archive(where,source,'rank-local',leaf_hashes=False,mapped=True,meter=False)
    literal=Archive(proper,source,'rank-local',leaf_hashes=False,mapped=True,meter=False)
    small=_Sections(where/'small-native',(b'VIsmall1',),mapped=True,meter=False)
    def threshold(idx):
        if idx>=nohash.j:
            return None
        end=small.rank('mask',idx)
        before=small.rank('mask',idx-1) if idx else 0
        return small.digest('hashes',end-1) if before!=end else None
    report={}
    try:
        require(nohash.map.tables['digests'][1]==0,'coded producer has an unpriced native hash bank')
        for e in sorted({1,(len(dates)+1)//2,len(dates)}):
            t=dates[e-1]
            old=Original(nohash,e)
            levels=read_bank(where,e)
            for family,queries in panels(old,budget,extra).items():
                amounts={}
                golden=None
                def native(idx):
                    return literal._hash(idx) if idx<literal.j else None
                for kind,checks,direct,expand in [('native',(),native,False),('threshold',(),threshold,False),('leaf_rebuild',(),None,False),
                                                   ('projected',levels,None,False),('client_full',(),None,True)]:
                    tic=process_time()
                    wire,gen=old.prove(queries,budget,checks,direct_hash=direct,expand_leaves=expand)
                    producer_time=process_time()-tic
                    tic=process_time()
                    opened,checked=verify(pins[e],queries,wire)
                    client_time=process_time()-tic
                    if golden is None:
                        golden=[opened.lookup(k) for k in queries]
                    else:
                        require(golden==[opened.lookup(k) for k in queries],'different original named values')
                    for k in queries[::max(1,len(queries)//7)]:
                        value,proof=opened.lookup(k,wire=True)
                        verify_lookup(pins[e],k,value,proof)
                        native_value,native_proof,_=literal.lookup(e,k)
                        require((value,proof)==(native_value,native_proof),'different native point after decoding')
                    amounts[kind]=dict(wire=len(wire),zstd3=len(CODEC.compress(wire)),sender=gen,receiver=checked,
                                       sender_cpu=producer_time,receiver_cpu=client_time)
                    if kind=='projected':
                        require(gen['hidden_frontiers']==amounts['native']['sender']['hidden_frontiers']
                                and checked['native_forks']==amounts['native']['receiver']['native_forks'],
                                'coded body changed ordinary hash work or minimal sibling word count')
                    if e!=len(dates) or family!='large_hidden':
                        continue
                    certified=[[k.encode(),v[0],v[1]] for k,v in pkg.items()]
                    windows=[]
                    for k in (frequent,b'!!unregistered:numeric-window!!'):
                        v,p,ticket=literal.lookup(e,k)
                        require(opened.lookup(k,wire=True)==(v,p),'different authenticated posting anchor')
                        for lo,hi,latest in ((0,t,True),(max(0,t-57),t,False)):
                            opening=literal.window(ticket,lo,hi,latest)
                            hits=verify_positions(v,0,t,lo,hi,latest,opening)
                            ps=posts.get(k,[])
                            true=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                            require(list(hits)==(true[-1:] if latest else true),'incomplete real posting window')
                            data=[opening.before,opening.hits,opening.after,opening.hidden,opening.ops] if opening is not None else None
                            original=[[p,rows[p],inclusion_path(raw.at(t),p)] for p in hits]
                            windows.append([k,lo,hi,latest,data,original])
                    packet=encode([t,raw.at(t).root,registered,pins[e],wire,certified,windows])
                    (where/f'{kind}.packet').write_bytes(packet)
                    (where/'request').write_bytes(encode(queries))
                    label='go' if case in ('go','go49152') else case
                    note=config('go' if label=='go' else 'sabre')[-1].resolve()
                    with TemporaryDirectory() as private:
                        destination=Path(private)
                        (destination/'packet').symlink_to((where/f'{kind}.packet').resolve())
                        (destination/'request').symlink_to((where/'request').resolve())
                        verdict=run([sys.executable,Path(__file__).resolve(),'detached',label,note,pub.resolve(),offline.resolve()],
                                    cwd=private,capture_output=True)
                        require(verdict.returncode==0,verdict.stderr.decode()[-1200:])
                    amounts[kind]['verified_complete']=dict(json.loads(verdict.stdout),bytes=len(packet),
                                                           zstd3=len(CODEC.compress(packet)),request_bytes=len(encode(queries)))
                report[f'{t}/{family}']=dict(keys=len(queries),methods=amounts)
    finally:
        nohash.close()
        literal.close()
        small.close()
    info=dict(case=case,source_size=signed_size,raw_records=len(rows),epochs=len(dates),budget=budget,bank=cost,
              navigation=(where/'rank-local-derived').stat().st_size,metadata=(where/'common').stat().st_size,
              full_map=(proper/'rank-local-derived').stat().st_size,measurements=report,
              scope='Archive contains checks for every old native map. Primitive leaf data and all raw/posting histories are common. Measured cold query response covers all requested map values and the declared additional posting windows. Original raw operator signatures and local VIndex issuer policy are verified; full mapper replay occurred in the independent source audit.')
    (where/'report.json').write_text(json.dumps(info,indent=2)+'\n')
    print(case,budget,cost,flush=True)


if __name__=='__main__':
    if sys.argv[1:2]==['detached']:
        result=detached(Path('packet').read_bytes(),decode(Path('request').read_bytes()),*sys.argv[2:])
        print(json.dumps(result))
    else:
        assay(sys.argv[1],int(sys.argv[2]) if len(sys.argv)>2 else 16)
