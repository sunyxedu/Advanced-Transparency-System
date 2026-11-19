"""Check stable short-tag ordering and the explicit width budget without measuring machine timings."""

from itertools import product
from random import Random

import balanced_history as balanced
from check_vindex_history import rejected
from stable_prefix_order import indices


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


if __name__=="__main__":
    print("stable exact orders",orders(),"wide bit budgets",width_budget())
