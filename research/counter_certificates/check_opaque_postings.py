"""Every original can be disclosed for sealing at most once, even across alternating concatenations."""

from dataclasses import replace
from random import Random
import cbor2

import blocked_posting_archive as storage
from check_vindex_history import rejected
from ct_cold_disclosure import TreeHash
import opaque_postings as history


def run(cap,n,shape):
    rng=Random(184+n)
    raw={3*i:(i*i+7).to_bytes(8,"big") for i in range(n)}
    hashes={i:TreeHash.leaf(r) for i,r in raw.items()}
    stack=[history.build(cap,((p,v),)) for p,v in hashes.items()]
    opened=set();joins=0
    while len(stack)>1:
        if shape=="left": i=0
        elif shape=="right": i=len(stack)-2
        elif shape=="alternating":i=0 if len(stack)%2 else len(stack)-2
        elif shape=="balanced":
            i=min(range(len(stack)-1),key=lambda j:stack[j].descriptor.ref(cap).count+stack[j+1].descriptor.ref(cap).count)
        else:i=rng.randrange(len(stack)-1)
        a,b=stack[i:i+2]
        l,r=a.descriptor.ref(cap),b.descriptor.ref(cap)
        merged,w=history.combine(cap,a,b,hashes.__getitem__)
        assert history.verify_merge(cap,l,r,w)==merged.descriptor.ref(cap)
        joins+=len(w.joins)
        for program,rows in w.fragments:
            for p,_ in rows:
                assert p not in opened
                opened.add(p)
            if len(rows)>1:
                bad=bytearray(program);bad[0]^=1
                rejected(history.verify_merge,cap,l,r,replace(w,fragments=((bytes(bad),rows),)))
        stack[i:i+2]=[merged]
    value=stack[0];ref=value.descriptor.ref(cap)
    snapshot=storage.freeze(cap,value)
    copy=storage.restore(cap,ref,snapshot,hashes.__getitem__)
    bad=cbor2.loads(snapshot)
    rejected(storage.restore,cap,replace(ref,root=bytes(32)),cbor2.dumps(bad),hashes.__getitem__)
    for _ in range(32):
        lo,hi=sorted((rng.randrange(3*n+1),rng.randrange(3*n+1)))
        for latest in (False,True):
            w,payload=history.open_range(cap,copy,lo,hi,latest,hashes.__getitem__,raw.__getitem__)
            truth=tuple((p,r) for p,r in raw.items() if lo<=p<hi)
            assert history.read_range(cap,ref,lo,hi,latest,w,payload)==(truth[-1:] if latest else truth)
    pages=value.center.summary.pages if value.center else 0
    assert pages<=2*n//cap and len(opened)<=n
    return len(opened),pages,joins,len(snapshot)


if __name__=="__main__":
    for cap in (4,16,64):
        print(cap,{name:run(cap,385,name) for name in ("left","right","alternating","balanced","random")},flush=True)
