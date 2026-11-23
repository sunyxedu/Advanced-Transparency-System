"""Independently scan every offered original RFC interval and decode its selected records."""

from random import Random
from monotone_graph import Reader
from reader_record_prices import Records,compile_prices,decode
from reader_raw_cover import RawCover,read_cover


def check():
    rng=Random(61329)
    checked=0
    for n in range(1,82):
        literal=[rng.randrange(1,80) for _ in range(n)]
        offers=[]
        for i in range(n):
            for _ in range(7):
                deps=tuple(rng.sample(range(i),rng.randrange(min(i,4)+1)))
                offers.append((i,deps,rng.randrange(86)))
        compiled=compile_prices(literal,offers)
        for (a,b),price in compiled.items():
            costs=list(literal[a:b])
            for i,deps,w in offers:
                if a<=i<b and all(a<=v<b for v in deps):
                    costs[i-a]=min(costs[i-a],w)
            assert sum(costs)==price
            checked+=1
    base=rng.randbytes(120)
    rows=[base+bytes([j])+base[:j%37] for j in range(80)]
    model=Records(rows)
    assert model.offers
    for a,b in model.prices:
        msg=model.encode(a,b);r=Reader(msg)
        assert r.take(1)==b'I' and decode(r,b-a)==rows[a:b]
        r.done()
    for needed in (set(),set(range(0,80,7)),set(range(80))):
        cover=RawCover(rows,needed,record_model=model)
        for h in range(81):
            result=read_cover(80,h,cover.root.digest,cover.encode(h))
            assert needed|set(range(h)) <= result.keys() and all(rows[p]==v for p,v in result.items())
    print(checked,'independently priced multi-prerequisite blocks and 243 verified prefix completions')


if __name__=='__main__':
    check()
