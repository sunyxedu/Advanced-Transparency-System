"""Compare fixed and compressed packet histories across empty, diverging and grafted subtrees."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import compact_packet_directory as compact
import packet_directory as fixed
from check_vindex_history import rejected
from packet_runs import Geometry,Row


def check(width,bits,bases,length):
    profile = fixed.Profile(width,bits,Geometry.make(bases))
    first,second = fixed.Archive(profile),compact.Archive(profile)
    shape = profile.geometry
    rng = Random(1519+width)
    routes = [0,1,2,3,(1 << width)-1]+[1 << j for j in range(0,width,max(1,width//9))]
    rows, held = [],[]
    reads = forks = 0
    for i in range(length):
        if i < 3*shape.limit:
            key = 0
        elif i < 7*shape.limit:
            key = (1,0,2,1)[i%4]
        elif i < 13*shape.limit:
            key = routes[4] if i%3 else 1
        else:
            key = rng.choice(routes)
        row = Row(key,i,sha256(i.to_bytes(8,"big")).digest())
        old = second.state
        hint = second.add(row)
        assert compact.update(profile,old,row,hint)==second.state
        if hint.batch is not None and hint.batch.old is not None:
            rejected(compact.update,profile,old,row,replace(hint,batch=replace(hint.batch,old=None)))
        first.add(row)
        rows.append(row)
        if i<3*shape.limit:
            assert not second.pages
        if type(second.top) is compact.Fork:
            forks += 1
        for q in {key,0,rng.getrandbits(width)}:
            for lo,hi in ((0,i+1),(i//4,i//2)):
                for latest in (False,True):
                    ev = second.open(q,lo,hi,latest)
                    got = compact.read(profile,second.state,i+1,q,lo,hi,latest,ev)
                    expected = tuple(v for v in rows if v.key==q and lo<=v.position<hi)
                    assert got == (expected[-1:] if latest else expected)
                    assert got == fixed.read(profile,first.state,i+1,q,lo,hi,latest,first.open(q,lo,hi,latest))
                    if i%19==0:
                        held.append((second.state,i+1,q,lo,hi,latest,ev,got))
                    reads += 1
        assert len(second.pages) <= max(0,len({v.key for v in rows})-1)
        assert all(len(page.queues)>=2 for page in second.pages.values())
    for state,n,q,lo,hi,latest,ev,results in held:
        assert compact.read(profile,state,n,q,lo,hi,latest,ev) == results
    assert forks and second.postings
    return dict(rows=length,reads=reads,old= len(held),fixed_pages=len(first.pages),
                compressed_pages=len(second.pages),distinct=len({v.key for v in rows}))


if __name__ == "__main__":
    for args in ((12,3,(2,3),178),(256,8,(2,2),112)):
        print(check(*args))
