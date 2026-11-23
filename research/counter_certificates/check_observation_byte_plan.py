"""Independent exhaustive costs, class membership checks, and the directed cut subproblem."""

from fractions import Fraction
from itertools import combinations
from random import Random
from observation_byte_plan import guaranteed_set,length_bands,lower_starts,plan,shared_set


def main():
    rng=Random(3219);tested=0
    for n in [*range(1,18),63,64,65,127,130]:
        for _ in range(15):
            xs=[rng.randrange(7) for _ in range(n)]
            req=[None if rng.randrange(6)==0 else rng.randrange(1<<7) if rng.randrange(2) else 0 for _ in xs]
            hid,cost=plan(xs,req,alphabet=7)
            old=[0]
            for j in range(1,n+1):
                best=1<<30
                for i in range(j):
                    length=j-i;header=next(c for lo,hi,c in length_bands(n) if lo<=length<=hi)
                    best=min(best,old[i]+header+length)
                    if all(v is not None for v in req[i:j]):
                        m=0
                        for v in req[i:j]:m|=v
                        if not any((m>>x)&1 for x in xs[i:j]):best=min(best,old[i]+header+1)
                old.append(best)
            assert old[-1]==cost
            for i,j,m in hid:assert all(v is not None and not v&~m and not (m>>x)&1 for x,v in zip(xs[i:j],req[i:j]))
            tested+=1
    for _ in range(80):
        edges=[(rng.randrange(11),rng.randrange(11)) for _ in range(20)]
        xs=[b for a,b in edges];req=[1<<a for a,b in edges]
        got,m=shared_set(xs,req,range(11))
        assert got==sum((m>>a)&1 and not (m>>b)&1 for a,b in edges)
        policy,v=guaranteed_set(xs,req)
        assert policy>=Fraction(sum(a!=b for a,b in edges),4) and policy<=got
    print(dict(exact_segmentations=tested,directed_cut_instances=80))


if __name__=='__main__':main()
