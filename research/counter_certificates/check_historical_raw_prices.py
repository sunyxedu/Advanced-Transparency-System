"""Cross-check every historical price against direct compression and independently verified original RFC bytes."""

from bisect import bisect_left
from random import Random
from tempfile import TemporaryFile
from seekable_raw_prices import DiskArchive,pack_archive

from historical_raw_prices import Archive,Credits
from reader_raw_cover import RawCover,read_cover
from reader_record_prices import Records


def audit_cascade():
    rng=Random(5197)
    table=Credits()
    for i in range(512):
        table.grow(i+1)
        for _ in range(rng.randrange(9)):
            if i:
                table.add(rng.randrange(i),i,rng.randrange(1,9))
        assert table.entries<=2*table.events
    for n in range(1,513):
        w,k=table.start(n)
        a=0
        while w>1:
            right=n>a+w//2
            j,value=table.descend(a,w,k,right,n)
            if right:
                a+=w//2
            w//=2
            assert j==bisect_left(table.lists.get((a,w),()),n,key=lambda ent:ent.time)
            k=j


def audit():
    rng=Random(17)
    family=[rng.randbytes(150)+rng.randbytes(120) for _ in range(4)]
    rows=[family[(i//4)%4]+bytes([i%72])*2 for i in range(73)]
    bank=Archive()
    for row in rows:
        bank.append(row)
    checks=0
    for n in range(1,len(rows)+1):
        model=Records(rows[:n])
        for need in (set(),{n-1},{0},set(range(1,n,7)),set(rng.sample(range(n),min(7,n)))):
            direct=RawCover(rows[:n],need,record_model=model)
            old=bank.query(n,need)
            assert old.root.digest==direct.root.digest
            for h in set([0,n,n//2,rng.randrange(n+1)]):
                assert old.cost(h)==direct.cost(h)
                a,b=old.encode(h),direct.encode(h)
                assert a==b
                answer=read_cover(n,h,direct.root.digest,a)
                assert (need|set(range(h)))<=answer.keys()
                checks+=1
    distant=Archive(distances=())
    original=[rng.randbytes(400) for _ in range(325)]
    original[-1]=original[0]+b' delta'
    for i,row in enumerate(original):
        distant.append(row,references=(0,) if i==len(original)-1 else ())
    assert distant.options[-1][-1][1][:1]==b'V'
    d=distant.query(len(original),set())
    assert read_cover(len(original),len(original),d.root.digest,d.encode(len(original)))[324]==original[-1]
    assert distant.root(300).full==1+sum(len(x[0][1]) for x in distant.options[:300])
    for cascading in (False,True):
        quotes=Archive(cascade=cascading,keep_payloads=False)
        for row in rows:
            quotes.append(row)
        with TemporaryFile() as f:
            f.write(pack_archive(quotes));f.flush()
            disk=DiskArchive(f)
            for n in range(1,len(rows)+1):
                target={0,n-1}
                oracle=bank.query(n,target)
                for alternative in (disk.query(n,target),quotes.query(n,target)):
                    assert alternative.root.digest==oracle.root.digest
                    for h in (0,n//2,n):
                        assert alternative.encode(h)==oracle.encode(h)
    print(checks,'matching historical acquisitions;',bank.credits.events,bank.credits.entries,'rebates and cascade entries')


if __name__=='__main__':
    audit_cascade()
    audit()
