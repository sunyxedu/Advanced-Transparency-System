"""Benchmark checked record-order certificates and the same gapped-anchor comparator at fixed width."""

import argparse
from array import array
from ctypes import CDLL,POINTER,c_int,byref
import json
from pathlib import Path
from random import Random
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

import relay_bucket_plan as bucket
import relay_rectangle_plan as rect

ROOT=Path('tmp/interleaved-native-2026-11-23')
LIB=ROOT/'anchors.so'


def build():
    ROOT.mkdir(exist_ok=True,parents=True)
    with TemporaryDirectory(dir=ROOT) as td:
        out=Path(td)/'a.so'
        subprocess.run(['c++','-O3','-std=c++17','-shared','-fPIC',Path(__file__).with_name('relay_anchor_control.cpp'),
                        '-o',out],check=True)
        out.replace(LIB)


def anchor(ranks,w):
    n=len(ranks);src=array('i',ranks);dst=array('i',[0])*(4*(n//w))
    require_valid=(sorted(ranks)==list(range(n)) and 1<=w<=n)
    assert require_valid
    f=CDLL(str(LIB.resolve())).relay_anchor
    ptr=POINTER(c_int);f.argtypes=[ptr,c_int,c_int,ptr,ptr];f.restype=c_int
    direction=c_int()
    addr=lambda v:(c_int*len(v)).from_buffer(v)
    k=f(addr(src),n,w,addr(dst),byref(direction))
    assert 1<=k<=n//w
    boxes=[tuple(dst[i*4:i*4+4]) for i in range(k)]
    for i,(a,b,c,d) in enumerate(boxes):
        assert 0<=a<=b<n and 0<=c<=d<n
        assert sum(c<=y<=d for y in ranks[a:b+1])>=w
        if i:
            assert boxes[i-1][1]<a and (d<boxes[i-1][2] if direction.value else boxes[i-1][3]<c)
    return k


def run(n,repeats,actual):
    if actual:
        from ct_balance_log import route
        import external_prefix_caps as caps
        labels=caps.decode(Path('tmp/go-scaled-direct-2026-11-22/native-labels.cbor').read_bytes())
        pairs=[(route(k),k,i) for i,ks in enumerate(labels) for k in sorted(set(ks))]
        seq=sorted(range(len(pairs)),key=lambda i:pairs[i]);ranks=[0]*len(seq)
        for r,i in enumerate(seq):ranks[i]=r
        n=len(ranks)
    else:
        ranks=list(range(n));Random(189+n).shuffle(ranks)
    result={}
    for w in [8,32,64]:
        timings={k:[] for k in ('gap','quarter','bucket')}
        counts={}
        for r in range(repeats):
            names=list(timings);names=names[r%3:]+names[:r%3]
            for name in names:
                t=perf_counter()
                if name=='gap':depth=anchor(ranks,w)
                else:depth=(rect.chain(ranks,w) if name=='quarter' else bucket.chain(ranks,w))[3]['depth']
                timings[name].append(perf_counter()-t);counts[name]=depth
        result[w]={k:dict(depth=counts[k],seconds=median(times),runs=times) for k,times in timings.items()}
    outfile=ROOT/('planning-'+('go49152' if actual else str(n))+'.json')
    outfile.write_text(json.dumps(result,indent=2)+'\n')
    print(outfile,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',action='store_true')
    p.add_argument('--actual',action='store_true');p.add_argument('--size',type=int,default=4096);p.add_argument('--repeats',type=int,default=3)
    a=p.parse_args()
    if a.build:build()
    run(a.size,a.repeats,a.actual)
