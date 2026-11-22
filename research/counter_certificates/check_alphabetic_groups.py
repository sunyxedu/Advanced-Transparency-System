"""Exhaust ordered outer trees with truly uneven fixed inner trees and check every proof cardinality."""

from functools import cache
from itertools import product
import json
from random import Random

from alphabetic_group_history import History,diagonal
from binary_batch_cost import minimax_internal_hashes


@cache
def profile(tree):
    if tree==1:
        return (0,0)
    a,b=map(profile,tree)
    return (0,*(1+max(a[t]+b[k-t] for t in range(max(0,k-len(b)+1),min(k,len(a)-1)+1))
                for k in range(1,len(a)+len(b)-1)))


@cache
def ordered(seq):
    if len(seq)==1:
        return (seq[0],)
    return tuple((a,b) for i in range(1,len(seq)) for a in ordered(seq[:i]) for b in ordered(seq[i:]))


def rfc(n):
    if n==1:
        return 1
    m=1 << ((n-1).bit_length()-1)
    return rfc(m),rfc(n-m)


def add(seq,schedule=None):
    tree=History(lambda a,b:(a,b),schedule=schedule)
    for t in seq:
        tree.append(t,profile(t)[1])
    return tree


def run():
    shapes=(1,(1,1),((1,1),1),(1,(1,1)),((1,1),(1,1)),(((1,1),1),1))
    cases=alternatives=0
    rng=Random(251)
    for length in range(1,8):
        seqs=(product(shapes,repeat=length) if length<=4 else
              (tuple(rng.choice(shapes) for _ in range(length)) for _ in range(40)))
        for groups in seqs:
            groups=tuple(groups)
            tree=add(groups)
            actual=profile(tree.root())
            tree.root()
            assert tree.joins+tree.publication_joins==len(groups)-1
            higher=add(groups,diagonal)
            relaxed=profile(higher.root())
            for row in ordered(groups):
                assert all(a<=b for a,b in zip(actual,profile(row),strict=True))
                alternatives+=1
            assert all(a<=b<=a+higher.plan.rank-1 for a,b in zip(actual,relaxed,strict=True))
            cases+=1
    sharp=[]
    for k in (1,2,3,4):
        h=(2*k).bit_length()+1
        m=(1<<(h-1))+1
        groups=(1,*((rfc(m),1)*k))
        n=k*(m+1)+1
        tree=add(groups)
        base=minimax_internal_hashes(n,k)
        got=profile(tree.root())[k]
        assert got-base==2*k and tree.size<4*n
        sharp.append(dict(k=k,records=n,source_groups=len(groups),best_indivisible=got,binary_optimum=base))
    return dict(fixed_group_sequences=cases,independent_bracketings=alternatives,sharp=sharp)


if __name__=="__main__":
    print(json.dumps(run(),sort_keys=True))
