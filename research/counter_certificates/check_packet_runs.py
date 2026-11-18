"""Check every mixed-radix carry, historical window and exact single-pass row count."""

from dataclasses import replace
from hashlib import sha256
from itertools import product

from check_vindex_history import rejected
from packet_runs import Archive, EMPTY, Geometry, Row, append, verify_query


def check(bases, keys):
    geometry = Geometry.make(bases)
    archive = Archive(geometry)
    recent = []
    reads = published = 0
    for i,key in enumerate(keys):
        row = Row(key,i,sha256(i.to_bytes(3,"big")).digest())
        recent.append(row)
        before = archive.state
        carry, packet = archive.add(row)
        checked, ordered = append(geometry,before,row,carry)
        assert checked == archive.state and ordered == packet
        if carry is not None:
            rejected(append,geometry,before,row,replace(carry,rest=bytes(32)))
            bad = (carry.order[0],)*len(carry.order)
            rejected(append,geometry,before,row,replace(carry,order=bad))
        if ordered is not None:
            assert ordered == tuple(sorted(recent,key=lambda v:v.order)) and archive.state == EMPTY
            recent = []
            published += 1
        assert geometry.pieces(archive.state.size) == tuple(len(x.rows) for x in archive.runs)
        for q in {key,3}:
            for lo,hi in ((0,i+1),(i//2,i),(i,i)):
                for latest in (False,True):
                    windows = archive.open(q,lo,hi,latest)
                    hits = tuple(v for v in recent if v.key==q and lo<=v.position<hi)
                    assert verify_query(geometry,checked,q,lo,hi,latest,windows) == (hits[-1:] if latest else hits)
                    reads += 1
    return reads,published


def prices(exponents):
    g = Geometry.make(1 << e for e in exponents)
    built = 0
    for i in range(g.limit-1):
        _, span = g.carry(i)
        built += span
    predicted = sum(g.limit - g.limit//a for a in g.bases)
    assert built == predicted
    archive = Archive(g)
    for p in range(g.limit-1):
        archive.add(Row(0,p,bytes(32)))
    windows = archive.open(1,0,g.limit,False)
    actual = sum(len(w.siblings)+1 for w in windows)
    expected = sum((base-1)*(1+sum(exponents[:j])) for j,base in enumerate(g.bases))
    assert actual == expected
    return actual,built


if __name__ == "__main__":
    checked = dispatched = 0
    for seq in product(range(2),repeat=6):
        r,n = check((2,2),seq)
        checked += r
        dispatched += n
    for bases in ((3,2),(2,2,3),(8,2),(4,4,2)):
        r,n = check(bases,[i%3 for i in range(2*Geometry.make(bases).limit+3)])
        checked += r
        dispatched += n
    for exponents in ((4,),(1,3),(3,1),(3,2,1),(2,2,2),(2,1,2)):
        print("log-radices, extreme opening fields, rebuilt rows",exponents,prices(exponents))
    print("checked windows and completed packets",checked,dispatched)
