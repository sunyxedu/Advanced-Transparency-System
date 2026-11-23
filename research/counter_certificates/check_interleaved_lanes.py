"""Check exact shared capacity and small spill certificates against independent multiconsumer schedules."""

from itertools import combinations
from random import Random

from interleaved_replay_plan import choose,exact_forward,merge_ready,near_full,obstruction,peak,two_lanes


def minimum_buffer(orders,selected):
    # At a source prefix, each lane can already have consumed exactly its available initial segment.
    n=sum(map(len,orders));value=0
    for t in range(n):
        available={i for i in selected if i<=t}
        done=0
        for seq in orders:
            for i in seq:
                if i not in selected:continue
                if i not in available:break
                done+=1
        value=max(value,len(available)-done)
    return value


def main():
    rng=Random(818);constraints=0
    for trial in range(280):
        n=rng.randrange(1,11)
        weights=[rng.randrange(1,8) for _ in range(n)]
        full=rng.sample(range(n),n)
        k=rng.randrange(n+1)
        orders=[full[:k],full[k:]]
        best=[0]*n;single=[0]*n
        for size in range(n+1):
            for values in combinations(range(n),size):
                chosen=set(values)
                score=sum(weights[i] for i in values)
                required=minimum_buffer(orders,chosen)
                assert peak(merge_ready(orders,chosen),chosen)==required
                best[required]=max(best[required],size)
                one=peak(full,chosen);single[one]=max(single[one],score)
                if required:
                    c=obstruction(orders,chosen,required-1)
                    assert c<=chosen and len(c)<=2*required and minimum_buffer(orders,c)>=required
                constraints+=1
        for b in range(min(5,n)):
            ans=exact_forward(full,b,weights)
            assert sum(weights[i] for i in ans)==max(single[:b+1])
            minimum_spills=n-max(best[:b+1])
            for cap in {max(0,minimum_spills-1),minimum_spills}:
                result=near_full(orders,b,cap)
                assert (result is not None)==(cap>=minimum_spills)
                if result is not None:assert minimum_buffer(orders,result)<=b
            _,chosen=two_lanes(orders,b,weights)
            assert minimum_buffer(orders,chosen)<=b
    print(dict(families=280,subsets=constraints))


if __name__=='__main__':main()
