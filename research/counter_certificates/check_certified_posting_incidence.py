"""Independent enumeration of every native group assignment and rectangular list-search budget on tiny cases."""

from itertools import combinations,product
from math import comb,prod
from random import Random

from certified_posting_incidence import Incidence,allocation,hints,ranges
from predicted_native_incidence import Correction


def run():
    models=assignments=budgets=0
    rng=Random(81365)
    for n in range(0,6):
        for m in range(0,4):
            for counts in product(range(1,n+1),repeat=m):
                if sum(counts)<n:
                    continue
                model=Incidence(n,counts)
                variants=[]
                for groups in product(*(combinations(range(n),k) for k in counts)):
                    if len(set().union(*groups))==n:
                        variants.append(groups)
                inclusion=sum((-1)**j*comb(n,j)*prod(comb(n-j,k) for k in counts) for j in range(n+1))
                assert len(variants)==model.total==inclusion
                seen=set()
                for v in variants:
                    j=model.rank(v)
                    assert j not in seen and model.at(j)==v
                    seen.add(j)
                assert seen==set(range(model.total))
                models+=1;assignments+=len(variants)
    for _ in range(300):
        ns=tuple(rng.randrange(1,16) for _ in range(rng.randrange(1,5)))
        ws=tuple(rng.randrange(1,5) for _ in ns)
        budget=rng.randrange(13)
        caps,space=allocation(ns,budget,ws)
        best=min(prod((n+d-1)//d for n,d in zip(ns,ds)) for ds in product(
                 *(range(1,min(n,1+budget//w)+1) for n,w in zip(ns,ws))) if
                 sum(w*(d-1) for w,d in zip(ws,ds))<=budget)
        assert space==best
        ranks=tuple(rng.randrange(n) for n in ns)
        encoded=hints(ranks,ns,caps)
        assert len(encoded)==((best-1).bit_length()+7)//8
        assert all(r in band and len(band)<=b for r,band,b in zip(ranks,ranges(encoded,ns,caps),caps))
        budgets+=1
    corrections=0
    for n in range(1,7):
        key=b'k'
        for _ in range(5):
            pred={key:sorted(rng.sample(range(n),rng.randrange(n+1)))}
            for k in range(1,n+1):
                for row in combinations(range(n),k):
                    meta,indices=Correction.make([key],{key:n},pred,{key:row})
                    model=Correction([key],{key:n},pred,meta)
                    assert model.patched(key,indices.get(key,0),pred[key],n)==row
                    corrections+=1
    return dict(marginals=models,assignments=assignments,budgets=budgets,predictor_corrections=corrections)


if __name__=='__main__':
    print(run())
