"""Check shared, optionally extended rank runs against independent original label sets and invalid openings."""

from copy import deepcopy
from random import Random

from ct_cold_disclosure import TreeHash
from rolling_window_proof import build, read
from single_successor_index import Index


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('invalid historical disclosure accepted')


def audit():
    rng = Random(813)
    count = 0
    for n in range(9):
        raw = [bytes([p, n]) for p in range(n)]
        labels = [set(k for k in (1, 3, 5) if rng.choice((True,False))) for _ in raw]
        rows = sorted((k,p,TreeHash.leaf(raw[p])) for p, keys in enumerate(labels) for k in keys)
        index = Index(rows)
        grouped = {}
        for k in range(7):
            for lo in range(n+1):
                for hi in range(lo,n+1):
                    for last in (False,True):
                        q = lo,hi,last
                        grouped.setdefault(k,[]).append(q)
                        expected = tuple((p,raw[p]) for p in range(lo,hi) if k in labels[p])
                        if last:
                            expected = expected[-1:]
                        qs = {k:[q]}
                        packet = build(index,qs,raw)
                        answers,_ = read(len(rows),index.global_tree.root(),qs,packet,n)
                        assert answers[k,*q] == expected
                        count += 1
        answers,_ = read(len(rows),index.global_tree.root(),grouped,build(index,grouped,raw),n)
        for (k,lo,hi,last),got in answers.items():
            hits = tuple((p,raw[p]) for p in range(lo,hi) if k in labels[p])
            assert got == (hits[-1:] if last else hits)
    raw = [bytes([p]) for p in range(64)]
    rows = [(1,p,TreeHash.leaf(v)) for p,v in enumerate(raw)]
    index = Index(rows)
    root = index.global_tree.root()
    qs = {1:[(12,17,False),(21,22,True)]}
    packet = build(index,qs,raw)
    for field, at in ((1,0),(1,16),(1,60),(2,-1)):
        bad = deepcopy(packet)
        field_bytes = bytearray(bad[field])
        field_bytes[at] ^= 1
        bad[field] = bytes(field_bytes)
        reject(lambda:read(64,root,qs,bad,64))
    bad = deepcopy(packet)
    bad[-1][0] = b'wrong raw'
    reject(lambda:read(64,root,qs,bad,64))
    reject(lambda:read(64,root,{1:[(0,63,False)]},packet,64))
    reject(lambda:read(64,bytes(32),qs,packet,64))
    print(count, 'separate original windows, nine whole batches and corruption controls')


if __name__ == '__main__':
    audit()
