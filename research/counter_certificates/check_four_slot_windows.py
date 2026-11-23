"""Serve full original historical raw-coordinate queries using the new physical-directory path format."""

import argparse
from bisect import bisect_left,bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random

import zstandard
import bulk_patricia_source as disk
from check_named_prefix_patricia import calendar,inputs,trace
from ct_balance_log import route
from four_slot_linked import read as point_read
from nested_binary_control import head
from check_four_slot_workloads import OUT,SAMPLES
from four_slot_archive import reload,verify
from multihead_repair_receiver import best_transport
import named_patricia_source as src
from packed_digit_runs import require


def linked_check(packet):
    payload=src.caps.decode(packet)[1];native=head(disk.item(payload)) if payload is not None else None
    def verify_item(layout,root,name,proof):
        commitment=point_read(root,route(name),proof)
        require((native.posting if native else None)==commitment,'different signed original terminal posting')
        return native
    return verify_item


def query_fixture(case,width):
    n=SAMPLES[case];raw,labels,leaves,sample,trust,_=inputs(case,n);dates=calendar(case,n,width)
    _,edits,views,parts,_=trace(labels,leaves,sample,trust,dates);positions=defaultdict(list)
    for i,keys in enumerate(labels):
        for k in set(keys):positions[k].append(i)
    popular=max(positions,key=lambda k:(len(positions[k]),k));all_names=sorted(positions);rng=Random(9162+n);queries=[]
    for e,size in enumerate([0,*dates]):
        touched=edits[e-1] if e else []
        victim=rng.choice(touched)[0] if touched else popular
        absent=victim+b'~np' if len(victim)<1020 else b'not-registered-in-NP-test'
        if absent in positions:absent=b'not-registered-in-NP-test'
        for j,(key,last) in enumerate(((popular,True),(victim,False),(rng.choice(all_names),True),(absent,False))):
            stop=max(0,size-1) if j==2 else size;lo=max(0,stop-16);q=key,stop,sample.tree.at(stop).root,lo,stop,last
            h=parts.get(key,());idx=bisect_right(h,e,key=lambda x:x[0]);root=h[idx-1][1] if idx else None
            ps=positions[key];a,b=bisect_left(ps,lo),bisect_left(ps,stop);wanted=ps[max(a,b-1) if last else a:b]
            queries.append((e,size,q,root,tuple((p,raw[p]) for p in wanted)))
    return raw,sample,views,queries


def exercise(archive,fixture,traffic=False):
    raw,sample,views,queries=fixture;zipper=zstandard.ZstdCompressor(level=9);unzip=zstandard.ZstdDecompressor()
    total=plain=dir_only=0;gold=sha256();tip=[];n=len(views)-1
    for epoch,size,query,part,expected in queries:
        packet=src.response(archive,epoch,query,part,sample.tree.at(size),raw)
        zipped=b'QZ1'+zipper.compress(packet);restored=unzip.decompress(zipped[3:])
        check_point=linked_check(restored) if traffic else verify
        actual=src.read(archive.layout,archive.root(epoch),views[epoch],query,restored,verify_point=check_point)
        require(actual==expected,'changed original complete, latest or absent historical result')
        plain+=len(packet);total+=len(zipped);dir_only+=len(archive.proof(epoch,query[0]))
        for p,v in actual:gold.update(p.to_bytes(8,'big')+sha256(v).digest())
        if epoch==n:tip.append(packet)
    final,codec=best_transport(tip)
    return dict(queries=len(queries),returned=gold.hexdigest(),mean_uncompressed=plain/len(queries),
        mean_independent_zstd9=total/len(queries),mean_native_path=dir_only/len(queries),
        final_four_full_batch_bytes=len(final),final_codec=codec)


def check(case,width,traffic=False):
    fixture=query_fixture(case,width);folder=OUT/(case+str(width));out={};nepochs=len(fixture[2])-1
    def layouts():
        if traffic:
            from check_four_slot_traffic import LINKED,LinkedReader
            for method in ('heaviest','best-first'):
                for policy in ('prefix-early','future'):
                    for wide in (False,True):
                        key=method+'-'+policy+'-'+('wide' if wide else 'binary')
                        yield key,LinkedReader(LINKED/('four-'+case+str(width))/(method+'-'+policy+'-linked'),nepochs,wide)
        else:
            for method in ('binary','radix4','paired','future-best','early-best','half-best'):
                for axis in ('hash','lex'):
                    label=axis+'-'+method;path=folder/label/'directory'
                    if path.exists():yield label,reload(path.read_bytes())
    for label,a in layouts():
        item=exercise(a,fixture,traffic)
        out[label]=item
        print(case,label,item['queries'],round(item['mean_uncompressed'],1),round(item['mean_independent_zstd9'],1),flush=True)
    require(len({v['returned'] for v in out.values()})==1,'layout goldens disagree')
    (folder/('traffic-queries.json' if traffic else 'full-queries.json')).write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('width',type=int)
    p.add_argument('--traffic',action='store_true');a=p.parse_args();check(a.case,a.width,a.traffic)
