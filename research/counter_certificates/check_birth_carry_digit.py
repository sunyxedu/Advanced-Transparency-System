"""Differentiate direct ternary reuse from the full insurance rule on all orderings of four genuine digit slots and random releases."""

from hashlib import sha256
from itertools import permutations
from random import Random

from balance_radix import Head
from birth_carry_digit import BirthCarry,PreviousRootCarry,encode_helpers,decode_helpers
from ct_balance_log import route
from four_slot_publisher import Geometry
from hot_digit_portfolio import HotDigit
from named_prefix_patricia import Archive,Layout,LEXICAL


def test(layout,frames):
    base=Archive(Geometry(layout));baseline=HotDigit(base,'insured');simple=BirthCarry(base);prior=PreviousRootCarry(base);states={};count=0
    for date,frame in enumerate(frames):
        entries=[]
        for name in frame:
            k=route(name);states[k]=states.get(k,0)+1
            h=Head(date+1,states[k],sha256(name+date.to_bytes(4,'big')).digest());entries.append((name,k,h))
        base.append(entries);v=base.roots[-1]
        for index in (baseline,simple,prior):index.store.roots.append(index.emit(v))
        assert baseline.store.root(date+1)==simple.store.root(date+1)==prior.store.root(date+1)
        assert prior.helpers is None and prior.cache=={0:0}
        restored=decode_helpers(simple,encode_helpers(simple));assert restored==simple.helpers
        simple.helpers=restored
        count+=1
    assert baseline.store.packed()[0]==simple.store.packed()[0]==prior.store.packed()[0]
    assert dict(prior.decision_counts)==dict(simple.decision_counts)==dict(baseline.decision_counts) and not baseline.decision_counts['buy']
    return count


def main():
    bins={};i=0;checks=0
    while len(bins)<4:
        key=f'field-{i}'.encode();bins[route(key)>>254]=key;i+=1
    for p in permutations(bins.values()):
        for last in ([],[p[0]],[p[1]],[p[2]],[p[0],p[1]]):
            frames=[[p[0],p[1]],[p[2]],[p[3],*last],[p[3]],[p[3]],[p[0]],[p[3]],[p[1],p[2]]]
            checks+=test(Layout(0),frames)
    rng=Random(20261123);keys=[f'map{x}'.encode() for x in range(64)]
    for axis in (0,LEXICAL):
        for _ in range(24):checks+=test(Layout(axis),[rng.sample(keys,rng.randrange(1,13)) for j in range(24)])
    print(checks,'held roots with identical entire archives and buy/reuse decisions')


if __name__=='__main__':main()
