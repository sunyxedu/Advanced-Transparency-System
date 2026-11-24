"""Exhaust all path choices in small trees and verify native roots across larger shapes."""

from itertools import combinations,product
from random import Random

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from optimal_posting_guards import entails,layout,make,pair,plan
from rank_page_cover import Directory
from vindex_history import leaf


def cost(guards,ends):
    return sum(32*d+(len(varint(p)) if kind=='equal' else 32)
               for (kind,d),p in zip(guards,ends,strict=True))


def brute():
    cases=0
    rng=Random(19)
    for m in range(1,6):
        for group in combinations(range(6),m):
            heights=group[::-1]
            options=[[('equal',h),*(('min',d) for d in range(h+1))] for h in heights]
            ends=sorted(rng.randrange(1<<b) for b in rng.choices((6,14,35,63),k=m))
            samples=[[('equal',h) for h in heights],*[layout(heights,k)[2][2] for k in (1,2,5,9,32)],
                     *[[rng.choice(v) for v in options] for _ in range(3)]]
            for needs in samples:
                best=min(cost(p,ends) for p in product(*options) if entails(p,needs))
                result=plan(heights,ends,needs)
                assert entails(result,needs) and cost(result,ends)==best,(heights,ends,needs,result,best)
                cases+=1
    return cases


def check():
    cases=brute()
    positions=[(i+5000)*8191 for i in range(1230)]
    archive=Directory(TreeHash,True)
    for p in positions:
        archive.append_leaf(leaf(p))
    accepted=0
    for n in range(1,461):
        for k in {1,2,3,4,5,7,12,63,n,n//3+1}:
            for counted in (False,True):
                packet=make(archive.at(n),positions,k,counted=counted)
                old,new=pair(0,positions[n],positions[n:n+k],packet)
                assert (old,new)==(archive.at(n).root,archive.at(n+k).root)
                accepted+=1
    print(cases,'exhaustive minimum-byte guard instances;',accepted,'canonical root pairs')


if __name__=='__main__':
    check()
