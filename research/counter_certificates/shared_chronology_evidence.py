"""Reuse known issuer roots, returned original record bytes and exposed singleton RFC hashes in one query."""

from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as rank
import shared_window_inputs as prior


def verify(pins,certified,values,proof):
    known={0:certified[1]} if 1 in certified else {}
    if not proof:
        require(not prior.targets(pins,certified),'missing original raw binding')
        return known
    if type(proof) is bytes:
        t=max(certified)
        r=Reader(proof)
        def observe(lo,n,h):
            if n==1:known[lo]=h
        rank._read_raw(t,rank._params(t,pins),(),pins,{},r,observe=observe);r.done()
        return known
    require(type(proof) is list and len(proof)==2 and type(proof[0]) is int and 0<=proof[0]<=6,'invalid shared raw proof')
    mode,data=proof
    if not mode:
        prior.verify(pins,certified,values,proof)
        return known
    reader=Reader(data)
    def fill(a,n):
        x=reader.take(32)
        if n==1:known[a]=x
        return x
    (prior.frontier if mode<=3 else prior.common)(pins,certified,values,mode,fill)
    reader.done()
    return known


def produce(tree,pins,certified,values):
    proof=prior.produce(tree,pins,certified,values)
    return proof,verify(pins,certified,values,proof)
