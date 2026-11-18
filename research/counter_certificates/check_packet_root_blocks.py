"""Check variable root batches, including a partially filled former root grafted below a new fork."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import compact_packet_directory as comp
import packet_directory as pd
from check_vindex_history import rejected
from packet_runs import Geometry,Row


def check():
    p = pd.Profile(16,2,Geometry.make((2,4)),True,True)
    store,rows = comp.Archive(p),[]
    rng = Random(812)
    checks,deliveries = 0,0
    for n in (1,3,1,7,8,2,5,4,1,8)*5:
        source = []
        for _ in range(n):
            i = len(rows)
            key = i%2 if i<5 else 1<<(i%13) if i<24 else rng.choice([1,2,3,0xffff,rng.getrandbits(16)])
            v = Row(key,i,sha256(i.to_bytes(3,"big")).digest())
            rows.append(v)
            source.append(v)
        before = store.state
        order,call = store.add_block(source)
        assert comp.update_block(p,before,source,order,call)==store.state and store.state.incoming.size==0
        if n>1:
            rejected(comp.update_block,p,before,source,(order[0],)*n,call)
        for key in {1,2,source[-1].key,12345}:
            for lo,hi in ((0,len(rows)),(len(rows)//3,len(rows)//2)):
                for latest in (False,True):
                    proof = store.open(key,lo,hi,latest)
                    got = comp.read(p,store.state,len(rows),key,lo,hi,latest,proof)
                    expected = tuple(v for v in rows if v.key==key and lo<=v.position<hi)
                    assert got==(expected[-1:] if latest else expected)
                    checks += 1
        deliveries += 1
    assert len(store.pages)>1
    rejected(comp.update_block,replace(p,block_root=False),before,source,order,call)
    return dict(blocks=deliveries,rows=len(rows),reads=checks,pages=len(store.pages))


if __name__=="__main__":
    print(check())
