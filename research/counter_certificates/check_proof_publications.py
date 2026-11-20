"""Compare the exact calendar to all three actions per epoch and exercise the online guarantee."""

from itertools import product
from random import Random

from proof_publications import audit,online,optimal


def brute(raw,w,sc,dc,k):
    best=None
    for actions in product(range(3),repeat=len(raw)):
        s=d=cost=0
        for i,act in enumerate(actions,1):
            if act:
                s=i
                cost+=sc[i-1]
            if act==2:
                d=i
                cost+=dc[i-1]
            if sum(raw[s:i])+sum(w[d:s])>k:
                break
        else:
            best=cost if best is None else min(cost,best)
    return best


def main():
    rng=Random(498)
    qty=ratio=0
    for n in range(9):
        for seed in range(46):
            w=[rng.randrange(1,8) for _ in range(n)]
            raw=[rng.randrange(1,15) for _ in range(n)]
            if seed%2==0:
                raw=[max(r,v) for r,v in zip(raw,w)]
            if seed%3:
                sc=[rng.randrange(10)]*n
                dc=[rng.randrange(14)]*n
            else:
                sc=[rng.randrange(10) for _ in w]
                dc=[rng.randrange(14) for _ in w]
            k=rng.randrange(20)
            args=(raw,w,sc,dc,k)
            exact=optimal(*args)
            assert exact.cost==brute(*args)
            audit(exact,*args)
            stream=online(*args)
            audit(stream,*args)
            if n and len(set(sc))==len(set(dc))==1 and all(r>=v for r,v in zip(raw,w)):
                assert stream.cost<=2*exact.cost+sc[0]+dc[0]
                ratio+=1
            qty+=1
    n=12288
    w=[1+(i*31337%19) for i in range(n)]
    raw=[2*x+(i%7) for i,x in enumerate(w)]
    args=(raw,w,[7]*n,[19]*n,96)
    exact=optimal(*args)
    stream=online(*args)
    assert audit(exact,*args)<=96 and audit(stream,*args)<=96
    print("exact exhaustive calendars",qty,"applicable online checks",ratio)
    print("large calendar epochs, budgets, exact and online costs",n,96,exact.cost,stream.cost)


if __name__=="__main__":
    main()
