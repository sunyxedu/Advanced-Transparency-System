"""Check stable short-tag ordering and the explicit width budget without measuring machine timings."""

from itertools import product
from random import Random

import balanced_history as balanced
from check_vindex_history import rejected
from stable_prefix_order import indices,lcp_order


def orders():
    cases=0
    for size in range(7):
        for keys in product((0,1,4,7,15),repeat=size):
            answer=sorted(range(len(keys)),key=keys.__getitem__)
            for t in (1,2,4):
                assert indices(keys,4,t)==answer
                cases+=1
    rng=Random(192)
    for width in (256,1024,4096):
        p=balanced.Profile(width,2,4,16,16)
        for _ in range(18):
            # Some tag runs have many copies of one key, others contain distinct full values.
            possible=[rng.getrandbits(width) for _ in range(12)]+list(range(12))
            rows=[(rng.choice(possible),i) for i in range(360)]
            assert p.order_rows(iter(rows))==sorted(rows,key=lambda v:v[0])
            cases+=1
    rejected(indices,(0,16),4,2)
    return cases


def width_budget():
    checked=0
    for a in range(16,128):
        w=1<<a
        for h in (a,a*a,1<<(a//2)):
            if h*h>w:
                continue
            address=2+h+a
            # Upper budget includes a source with q polynomial in N+M+W.
            t=9*(h+a)+a*a+6
            tags_and_handles=t+address
            assert h*tags_and_handles<=32*w
            g=1<<(a//8)
            assert g*(tags_and_handles+g.bit_length())<=4*w
            checked+=1
    return checked


def equal_block_budget():
    reads=[]
    class Traced:
        def __init__(self,value):
            self.value=value

        def __len__(self):
            return len(self.value)

        def __getitem__(self,slice_):
            block=self.value[slice_]
            reads.append(block)
            return block

    rng=Random(217)
    cases=0
    for size in range(1,58):
        for block in (1,2,5,17):
            values=[bytes(22)+rng.getrandbits(16).to_bytes(2,"big") for _ in range(size)]
            values[1::3]=[values[0]]*len(values[1::3])
            reads.clear()
            order=lcp_order([Traced(s) for s in values],block)
            assert order==sorted(range(size),key=values.__getitem__)
            actual=sum(a==b for a,b in zip(reads[::2],reads[1::2],strict=True))
            expected=0
            for i,j in zip(order,order[1:]):
                for start in range(0,24,block):
                    if values[i][start:start+block]!=values[j][start:start+block]:
                        break
                    expected+=1
            assert actual==expected and len(reads)//2-actual<=size*(size-1).bit_length()
            cases+=1
    return cases


if __name__=="__main__":
    print("stable exact orders",orders(),"wide bit budgets",width_budget(),"exact LCP sums",equal_block_budget())
