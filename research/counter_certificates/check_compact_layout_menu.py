"""Compare the independently certified minimum root cover with all subfamilies on small source cases."""

from collections import Counter
from itertools import combinations
import json
from random import Random

from alphabetic_layout_menu import Catalogue
from ct_cold_disclosure import TreeHash
import weighted_occurrence_profile as prices


def run():
    rng=Random(1729)
    families=choices=checks=0
    for _ in range(240):
        sizes=[rng.randrange(1,10) for _ in range(rng.randrange(2,11))]
        atoms=[TreeHash.leaf(i.to_bytes(8,'big')) for i in range(len(sizes))]
        h=[]
        g=Counter()
        for s in sizes:
            q,c=prices.canonical(s)
            g.update(dict(c))
            h.append(prices.gate(g,q,2))
        base=prices.positive_parts(g)
        n=sum(sizes)
        full=Catalogue(atoms,h)
        optimal=Catalogue(atoms,h,base=base,positions=n)
        vectors=[]
        for i in range(len(full.ids)):
            total=g+prices.outer(h,full.at(i))
            vectors.append(prices.costs(prices.positive_parts(total),range(1,n+1)))
        ideal=list(map(min,zip(*vectors,strict=True)))
        minimum=None
        for d in range(1,len(vectors)+1):
            for v in combinations(vectors,d):
                choices+=1
                if list(map(min,zip(*v,strict=True)))==ideal:
                    minimum=d
                    break
            if minimum is not None:
                break
        assert minimum==len(optimal.ids)
        retained=[]
        for i in range(minimum):
            total=g+prices.outer(h,optimal.at(i))
            retained.append(prices.costs(prices.positive_parts(total),range(1,n+1)))
        for k,v in enumerate(ideal,1):
            assert retained[optimal.select(k,base)][k-1]==v
            checks+=1
        families+=1
    return dict(candidate_families=families,exhaustive_subfamilies=choices,verified_cardinalities=checks)


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True))
