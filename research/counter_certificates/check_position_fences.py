"""Check the honest word locator against independent fences, splits and single-child moves."""

from bisect import bisect_left
from dataclasses import replace
from hashlib import sha256
from random import Random

from check_dynamic_fusion_node import NodeProfile
from check_vindex_history import rejected
from position_fences import Fences, Opaque, Page, preserves_contents, verify_route


def check_fences():
    cases = 0
    rng = Random(871)
    for width, cap in ((256,4),(4096,8)):
        profile = NodeProfile.make(width,cap)
        for count in range(cap+1):
            for pivots in (sorted(rng.getrandbits(width) for _ in range(count)),
                           [(1 << (width-1))+2*j for j in range(count)]):
                fences = Fences(profile,pivots)
                probes = {0,(1 << width)-1,*pivots}
                probes.update((key+d) % (1 << width) for key in pivots for d in (-1,1))
                probes.update(rng.getrandbits(width) for _ in range(8))
                for key in probes:
                    decision = fences.decision(key)
                    i = bisect_left(pivots,key)
                    assert verify_route(fences.log.state,width,key,decision) == 2*i+int(key in pivots)
                    rejected(verify_route,fences.log.state,width,key,replace(decision,rank=i+1))
                    cases += 1
    return cases


def check_reorganization():
    h = lambda i: sha256(i.to_bytes(2,"big")).digest()
    values = tuple((2*i,h(i)) for i in range(1,18))
    children = tuple(Opaque(0,h(100+i)) for i in range(len(values)+1))
    whole = Page(1,values,children)
    def split(i):
        return Page(2,(values[i],),(Page(1,values[:i],children[:i+1]),
                                    Page(1,values[i+1:],children[i+1:])))
    for i in range(1,len(values)-2):
        one, other = split(i), split(i+1)
        preserves_contents(whole,one)
        preserves_contents(one,other)
        left,right = other.children
        bad = replace(right,children=(left.children[-1],*right.children[1:]))
        rejected(preserves_contents,one,replace(other,children=(left,bad)))
        bad = replace(other,items=((other.items[0][0],h(800)),))
        rejected(preserves_contents,one,bad)
    return len(values)-3


if __name__ == "__main__":
    print(dict(routes=check_fences(),split_and_move_pairs=check_reorganization()))
