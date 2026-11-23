"""Compare both historical rank permutations and range endpoints with independent explicit sorted prefixes."""

from bisect import bisect_left
from random import Random

from shared_prefix_wavelet import Plane, Routing, packed


def run():
    rng=Random(938100)
    ranks=0
    for n in (0,1,7,12,31,255,256,257,501):
        bits=[rng.randrange(2) for _ in range(n)]
        for forced in (bits,[0]*n,[1]*n):
            plane=Plane(n,packed(forced));zeros=[];ones=[]
            for i,bit in enumerate(forced):
                assert plane.rank(i)==len(ones) and plane.one(i)==bit
                (ones if bit else zeros).append(i)
            assert plane.rank(n)==len(ones)
            assert [plane.select(0,k) for k in range(len(zeros))]==zeros
            assert [plane.select(1,k) for k in range(len(ones))]==ones
    for n in range(45):
        names=[[],[42]]
        if n:
            names.append(sorted(set(rng.choices(range(32),k=rng.randrange(18)))))
        for dictionary in names:
            rows=[rng.choices(dictionary,k=rng.randrange(6)) if dictionary else [] for _ in range(n)]
            flat=[(key,p) for p,row in enumerate(rows) for key in sorted(set(row))]
            route=Routing(Routing.build(rows))
            for h in sorted({0,n,n//2,rng.randrange(n+1)}):
                old=sorted((k,p,j) for j,(k,p) in enumerate(flat) if p<h)
                assert route.event_count(h)==len(old)
                lookup=[(k,p) for k,p,_ in old]
                for j,(k,p,e) in enumerate(old):
                    assert route.sorted_rank(h,e)==j and route.select_event(h,j)==(k,e,p)
                    ranks+=1
                for key in [0,2,9,31,42,9000]:
                    for p in (0,h//2,h,h+8):
                        assert route.lower_bound(h,key,p)==bisect_left(lookup,(key,p))
    return ranks


if __name__=='__main__':
    print(run())
