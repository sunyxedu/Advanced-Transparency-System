"""Finite exact witnesses for the cost of learning an unknown partition of opaque mutable Merkle leaves."""

from fractions import Fraction
from functools import lru_cache
from itertools import combinations
from math import comb


@lru_cache(None)
def shapes(keys):
    """All binary grouping choices, ordering the two children by their smallest key."""
    if len(keys)==1:
        return keys
    first,*others = keys
    trees = []
    for count in range(len(others)):
        for rest in combinations(others,count):
            left = (first,*rest)
            right = tuple(k for k in others if k not in rest)
            trees.extend((a,b) for a in shapes(left) for b in shapes(right))
    return tuple(trees)


def causal_optima(sizes):
    """Full-information Bellman comparison; every used expression remains cached for free."""
    n = sum(sizes)
    keys = tuple(range(n))
    layouts = shapes(keys)
    interner = {}

    def term(tree,updated):
        if type(tree) is int:
            return (tree,bool(updated>>tree&1)),0
        a,left = term(tree[0],updated)
        b,right = term(tree[1],updated)
        rank = interner.setdefault((a,b),len(interner))
        return rank,(1<<rank)|left|right

    @lru_cache(None)
    def versions(updated):
        return tuple(term(tree,updated)[1] for tree in layouts)

    @lru_cache(None)
    def live(updated):
        result = 0
        for mask in versions(updated):
            result |= mask
        return result

    def evaluate(known):
        @lru_cache(None)
        def future(t,updated,bank):
            if t==len(sizes):
                return Fraction(0)
            choices = (tuple(range(sum(sizes[:t]),sum(sizes[:t+1]))),) if known else combinations(
                [k for k in keys if not updated>>k&1],sizes[t])
            subtotal = 0
            cases = 0
            for batch in choices:
                now = updated | sum(1<<k for k in batch)
                retained = bank & live(now)
                if t+1==len(sizes):
                    price = min((nodes & ~retained).bit_count() for nodes in versions(now))
                else:
                    price = min((nodes & ~retained).bit_count()+future(t+1,now,retained|nodes)
                                for nodes in versions(now))
                subtotal += price
                cases += 1
            return Fraction(subtotal,cases)
        return min(nodes.bit_count()+future(0,0,nodes) for nodes in versions(0))

    return evaluate(False),evaluate(True)


def minimum_capped_mass(n,cap):
    """Minimize the untouched-leaf charging potential over all shapes, without assuming balance."""
    scores = [0]*(n+1)
    for leaves in range(2,n+1):
        scores[leaves] = min(scores[i]+scores[leaves-i] for i in range(1,leaves//2+1))+min(leaves,cap)
    return scores


def survival(population,cohorts,k):
    """Exact expected number of current/future roots before the first of k old heads changes."""
    remaining = population
    denom = comb(population,k)
    uses = Fraction(1)
    for count in cohorts:
        remaining -= count
        if remaining < k:
            break
        uses += Fraction(comb(remaining,k),denom)
    return uses


def audit():
    mass_cases = lifetime_cases = 0
    for cap in range(1,49):
        for r,m in enumerate(minimum_capped_mass(112,cap)[1:],1):
            assert 1<<m >= min(r,cap)**r
            mass_cases+=1
    for groups in ((1,)*12,(2,)*16,(5,)*9,(8,)*7,(4,7,5,6,7,4,4,7),(7,4,4,7,6,5,7,4)):
        for t in range(len(groups)):
            rest = groups[t:]
            n = sum(rest)
            for k in range(1,n+1):
                assert survival(n,rest,k) <= 1+Fraction(n,min(rest)*k)
                lifetime_cases+=1
    costs = {}
    for sizes in ((1,1),(1,2),(2,2),(1,1,2),(1,1,1,1),(2,3)):
        expected,clairvoyant = causal_optima(sizes)
        assert expected>=clairvoyant and clairvoyant.denominator==1
        costs[str(sizes)] = str(expected),str(clairvoyant)
    return dict(capped_mass_cases=mass_cases,lifetime_cases=lifetime_cases,
                costs_including_initial_native_root=costs)


if __name__=='__main__':
    import json
    print(json.dumps(audit(),indent=2))
