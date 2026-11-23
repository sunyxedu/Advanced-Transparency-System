"""Serve full original historical raw-coordinate queries using the new physical-directory path format."""

import argparse
from bisect import bisect_left,bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random

import zstandard
from check_named_prefix_patricia import calendar,inputs,trace
from check_four_slot_workloads import OUT,SAMPLES
from four_slot_archive import reload,verify
from multihead_repair_receiver import best_transport
import named_patricia_source as src
from packed_digit_runs import require


def check(case,width):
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
    folder=OUT/(case+str(width));out={};zipper=zstandard.ZstdCompressor(level=9);unzip=zstandard.ZstdDecompressor()
    for method in ('binary','radix4','paired','future-best','early-best','half-best'):
        for axis in ('hash','lex'):
            label=axis+'-'+method;file=folder/label/'directory'
            if not file.exists():continue
            a=reload(file.read_bytes());total=plain=dir_only=0;gold=sha256();tip=[]
            for e,size,q,part,expected in queries:
                packet=src.response(a,e,q,part,sample.tree.at(size),raw)
                zipped=b'QZ1'+zipper.compress(packet);restored=unzip.decompress(zipped[3:])
                actual=src.read(a.layout,a.root(e),views[e],q,restored,verify_point=verify)
                require(actual==expected,'changed original complete, latest or absent historical result')
                plain+=len(packet);total+=len(zipped);dir_only+=len(a.proof(e,q[0]))
                for p,v in actual:gold.update(p.to_bytes(8,'big')+sha256(v).digest())
                if e==len(dates):tip.append(packet)
            final,codec=best_transport(tip)
            out[label]=dict(queries=len(queries),returned=gold.hexdigest(),mean_uncompressed=plain/len(queries),
                mean_independent_zstd9=total/len(queries),mean_native_path=dir_only/len(queries),
                final_four_full_batch_bytes=len(final),final_codec=codec)
            print(case,label,len(queries),round(plain/len(queries),1),round(total/len(queries),1),flush=True)
    require(len({v['returned'] for v in out.values()})==1,'layout goldens disagree')
    (folder/'full-queries.json').write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('width',type=int)
    a=p.parse_args();check(a.case,a.width)
