"""Compare the relay characterization and its optimization with literal read/emit schedules."""

from itertools import combinations, permutations
from random import Random

from interleaved_replay_plan import choose, peak


def simulate(order, chosen):
    seen=set()
    source=iter(sorted(chosen))
    high=0
    for v in order:
        if v not in chosen:continue
        if v in seen:
            seen.remove(v)
        else:
            for q in source:
                if q==v:break
                seen.add(q)
            else:raise AssertionError('cannot materialize the next row')
        high=max(high,len(seen))
    assert not seen
    return high


def check():
    rng=Random(212)
    cases=masks=0
    for n in range(8):
        for order in permutations(range(n)):
            if n>=6 and rng.randrange(8):continue
            weights=[rng.randint(1,8) for _ in order]
            best=[0]*(n+1)
            for size in range(n+1):
                for ids in combinations(order,size):
                    s=set(ids);k=simulate(order,s)
                    assert peak(order,s)==k
                    best[k]=max(best[k],sum(weights[i] for i in s));masks+=1
            for b in range(min(3,n)+1):
                s=choose(order,b,weights,exact_one=True)
                assert simulate(order,s)<=b
                if b<=1:assert sum(weights[i] for i in s)==max(best[:b+1])
            cases+=1
    print(dict(permutations=cases,selected_subsets=masks))


if __name__=='__main__':check()
