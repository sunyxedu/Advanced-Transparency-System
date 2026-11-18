"""Cross-check stopped recursive calls and the union of finalized and still-buffered history."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
from packet_directory import Archive, GENESIS, Profile, Terminal, read, update
from packet_runs import Geometry, Row


def counts(batch):
    if batch is None:
        return 0,0,0
    visits, terminals, opened = 1,0,len(batch.old)
    for _,c in batch.dispatches:
        if type(c) is Terminal:
            terminals += 1
        else:
            sub, done, before = counts(c)
            visits += sub
            terminals += done
            opened += before
    return visits,terminals,opened


def exercise(width,bits,bases,length):
    p = Profile(width,bits,Geometry.make(bases))
    arch,expected = Archive(p),GENESIS
    rng = Random(1937+width*p.geometry.limit)
    all_rows = []
    hot = 1
    reads = visits = terminals = opened = crest = 0
    pins = []
    for pos in range(length):
        roll = rng.randrange(9)
        if pos < 3*p.geometry.limit or roll<3:
            key = hot
        elif roll<6:
            key = rng.randrange(1 << min(5,width))
        else:
            key = rng.getrandbits(width)
        row = Row(key,pos,sha256(pos.to_bytes(8,"big")).digest())
        all_rows.append(row)
        before = expected
        hint = arch.add(row)
        expected = update(p,before,row,hint)
        assert expected==arch.state
        sub,done,old = counts(hint.batch)
        visits += sub
        terminals += done
        opened += old
        crest = max(crest,sub)
        if hint.batch is not None and hint.batch.dispatches:
            rejected(update,p,before,row,replace(hint,batch=replace(hint.batch,dispatches=())))
        for q in {key,hot,rng.getrandbits(width)}:
            for lo,hi in ((0,pos+1),(pos//3,pos//2)):
                for latest in (False,True):
                    e = arch.open(q,lo,hi,latest)
                    answer = read(p,expected,pos+1,q,lo,hi,latest,e)
                    expected_rows = tuple(v for v in all_rows if v.key==q and lo<=v.position<hi)
                    assert answer == (expected_rows[-1:] if latest else expected_rows)
                    reads += 1
                    if pos%23 == 0 and latest:
                        pins.append((expected,pos+1,q,lo,hi,e,answer))
        if pos % 11 == 0:
            ev = arch.open(hot,0,pos+1,False)
            if ev.levels:
                rejected(read,p,expected,pos+1,hot,0,pos+1,False,replace(ev,levels=()))
            if ev.finalized:
                rejected(read,p,expected,pos+1,hot,0,pos+1,False,replace(ev,finalized=None))
        pending = arch.incoming.state.size + sum(q.state.size for node in arch.pages.values()
                                                  for q in node.queues.values())
        posted = sum(len(s.positions) for s in arch.postings.values())
        assert pending+posted == len(all_rows)
    for root,size,key,lo,hi,e,answer in pins:
        assert read(p,root,size,key,lo,hi,True,e)==answer
    assert visits*p.geometry.limit <= length*p.depth
    return dict(width=width,bits=bits,radices=bases,rows=length,reads=reads,old_pins=len(pins),
                checked_pages=visits,full_leaf_packets=terminals,old_cells=opened,peak_pages=crest)


if __name__ == "__main__":
    for config in ((5,2,(2,2),131),(15,4,(2,3),217),(64,8,(4,2),117),(256,8,(2,),37)):
        print(exercise(*config))
