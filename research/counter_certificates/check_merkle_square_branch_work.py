"""Count distinct native Merkle² two-child branch inputs across completed chronological intervals."""

import argparse
from base64 import b64decode,b64encode
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256,shake_128
from itertools import permutations
import json
from pathlib import Path
from random import Random
from types import SimpleNamespace

from check_merkle_square_public import build
from check_merkle_square_source import native
from terminal_bucket_log import partition


def shake(*parts):
    return shake_128(b"".join(parts)).digest(32)


def bit_bytes(key):
    return bytes((v >> j)&1 for v in key for j in reversed(range(8)))


def cost(order,keys,values):
    all_messages=set()
    mixed_count=total=0
    routing=[shake(k) for k in keys]
    routes=[int.from_bytes(k,"big") for k in routing]
    bits=[bit_bytes(k) for k in routing]
    position={r:i for i,r in enumerate(order)}
    leaves={r:shake(keys[r],values[r],position[r].to_bytes(4,"little")) for r in order}
    profile=SimpleNamespace(depth=256,bits=1)
    def chronological(first,stop):
        if stop-first==1:
            x=order[first]
            return shake(bits[x],leaves[x])
        mid=(first+stop)//2
        left,right=chronological(first,mid),chronological(mid,stop)
        ranks=sorted(order[first:stop],key=routes.__getitem__)
        top=partition(profile,[(routes[r],None) for r in ranks])
        def prefix(n,start):
            nonlocal mixed_count,total
            x=ranks[n.first]
            if n.level is None:
                side=1 if position[x]<mid else 2
                return shake(bits[x][start:],leaves[x],position[x].to_bytes(4,"little")),side
            (a,sa),(b,sb)=[prefix(c,n.level) for c in n.children]
            colors=sa|sb
            message=bits[x][start:n.level]+a+b
            all_messages.add(message)
            total+=1
            mixed_count+=colors==3
            return shake(message),colors
        prefix_hash,_=prefix(top,0)
        if top.level!=0:
            prefix_hash=shake(prefix_hash)
        return shake(left,right,prefix_hash)
    root=chronological(0,len(order))
    assert mixed_count<=len(all_messages)<=total
    return root,dict(two_child_calls=total,distinct_messages=len(all_messages),mixed=mixed_count)


def exact_average(routes):
    """Enumerate all eight-key orders using cached colored subtree sets."""
    routes=[int.from_bytes(r,"big") for r in routes]
    profile=SimpleNamespace(depth=256,bits=1)
    @lru_cache(None)
    def mixed(members,left):
        ranks=sorted(members,key=routes.__getitem__)
        top=partition(profile,[(routes[i],None) for i in ranks])
        def visit(v):
            if v.level is None:
                return 0,1 if ranks[v.first] in left else 2
            (n,a),(m,b)=map(visit,v.children)
            return n+m+int((a|b)==3),a|b
        return visit(top)[0]
    score=orders=0
    for p in permutations(range(8)):
        for width in (2,4,8):
            for start in range(0,8,width):
                score+=mixed(frozenset(p[start:start+width]),frozenset(p[start:start+width//2]))
        orders+=1
    mean=Fraction(score,orders)
    assert mean>=12
    return orders,str(mean)


def main(a):
    binary,harness,go=build(a)
    rnd=Random(63771)
    keys=[sha256(b"distinct source key"+i.to_bytes(4,"big")).digest() for i in range(1024)]
    values=[rnd.randbytes(48) for _ in keys]
    routes=[shake(k) for k in keys]
    assert len(set(routes))==len(keys)
    records=[]
    for h in (1,2,3,4,5,6,7,8,9,10):
        n=1 << h
        sorted_keys=sorted(range(n),key=routes.__getitem__)
        reverse=[sorted_keys[int(f"{i:0{h}b}"[::-1],2)] for i in range(n)]
        random_order=list(range(n))
        rnd.shuffle(random_order)
        for name,order in (("reverse sorted ranks",reverse),("random order",random_order)):
            root,stats=cost(order,keys,values)
            batch=dict(End=n,Entries=[dict(Key=b64encode(keys[i]).decode(),Value=b64encode(values[i]).decode()) for i in order])
            reference=native(binary,[batch],[])["Digest"]
            assert reference["Size"]==n and [b64decode(s) for s in reference["Roots"]]==[root]
            assert stats["two_child_calls"]==n*h-n+1
            if name=="reverse sorted ranks":
                assert stats["distinct_messages"]==stats["mixed"]==stats["two_child_calls"]
            records.append(dict(entries=n,ordering=name,original_digest=root.hex(),**stats))
    orders,mean=exact_average(routes[:8])
    info=dict(upstream_harness=harness,go=go,keys="deterministic local distinct values; no live operator writes",
              eight_key_orders=orders,eight_key_mean_mixed=mean,cases=records)
    (a.output/"work.json").write_text(json.dumps(info,indent=2)+"\n")
    print(orders,mean,records[-2:],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("upstream","go","output"):
        p.add_argument(f,type=Path)
    main(p.parse_args())
