"""Compare one-pass reorder checks on original emissions; verify the public set profile's published vector."""

from base64 import b64decode
from hashlib import sha256
from pathlib import Path
from secrets import randbelow
from statistics import median
from time import process_time_ns
import json,os

from bench_temporal_native_source import ROOT
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from lattice_reorder_control import KAT,LIB,LtSet,REVISION
from native_reorder_tape import FIELD,Product
from remote_native_residual import named,key_route
from scaled_go_direct_source import CORPUS
from verified_stream_shuffle import Banks,Tails


def run():
    if hasattr(os,'sched_getaffinity'):os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    reference=LtSet();reference.object(b'a');reference.object(b'hello')
    assert sha256(reference.seal()[1]).hexdigest()==KAT
    path=Path('tmp/go-scaled-direct-2026-11-22')
    labels=caps.decode((path/'native-labels.cbor').read_bytes())
    data=json.loads(CORPUS.read_bytes())['Texts'];items=[]
    for p,ks in enumerate(labels):
        h=TreeHash.leaf(b64decode(data[p],validate=True))
        items.extend(named(k,p)+h for k in sorted(set(ks)))
    order=sorted(range(len(items)),key=lambda i:key_route(items[i]))
    greedy=Tails();ids=[greedy.insert(key_route(v)) for v in items]
    stats={}
    for method in ('sha','private','lattice'):
        times=[]
        for r in range(7):
            start=process_time_ns()
            if method=='sha':
                a=Banks(len(greedy.items));b=Banks(len(greedy.items))
                for i,v in enumerate(items):a.add(ids[i],v)
                for i in order:b.add(ids[i],items[i])
            else:
                challenge=randbelow(FIELD)
                a,b=(Product(challenge),Product(challenge)) if method=='private' else (LtSet(),LtSet())
                for v in items:a.add(v)
                for i in order:b.add(items[i])
            seal=a.seal();assert seal==b.seal()
            times.append((process_time_ns()-start)/1e6)
            if method=='sha':b.add(ids[0],items[0])
            else:b.add(items[0])
            assert b.seal()!=seal
        stats[method]=dict(median_cpu_ms=median(times),runs=times)
    return dict(occurrences=len(items),width=len(greedy.items),methods=stats,kat=KAT,
                compiled_reference=sha256(LIB.read_bytes()).hexdigest(),blake2_reference_revision=REVISION,
                timed_portions='two accumulator passes and equality; encoded values, order and SHA lane labels precomputed')


if __name__=='__main__':
    result=run();(ROOT/'set-controls.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print({k:v['median_cpu_ms'] for k,v in result['methods'].items()})
