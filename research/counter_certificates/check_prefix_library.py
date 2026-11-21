"""Exhaust permanently cached overlapping set systems and check per-unit and per-reader dominance."""

from itertools import accumulate, product
import json
from random import Random

from prefix_compaction_cost import uniform_cost, weighted_optimum
from prefix_library import normalize_library
from prefix_resource_frontier import schedules


def ids(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length()-1
        mask ^= bit


def compare(sizes, packs, queries):
    starts = normalize_library(sizes,packs,queries)
    used = {p for q in queries for p in q}
    original = [sum((packs[p] >> u)&1 for p in used) for u in range(sum(sizes))]
    offsets = (0,*accumulate(sizes))
    stack = []
    new = [0]*sum(sizes)
    for i, lo in enumerate(starts):
        actual_lo = i
        while stack and stack[-1] >= lo:
            actual_lo = stack.pop()
        assert actual_lo == lo
        stack.append(lo)
        assert len(stack) <= len(set(queries[i]))
        for u in range(offsets[lo],offsets[i+1]):
            new[u] += 1
    assert all(a <= b for a,b in zip(new,original,strict=True))


def subset_covers(units):
    """For every possible library, minimize the number of references for every exact union."""
    nmask = 1 << units
    best = [[0]+[-1]*(nmask-1)]
    for family in range(1,1 << (nmask-1)):
        bit = family & -family
        pack = bit.bit_length()
        old = best[family ^ bit]
        new = old.copy()
        for support, query in enumerate(old):
            if query < 0:
                continue
            target = support | pack
            candidate = query | bit
            if new[target] < 0 or candidate.bit_count() < new[target].bit_count():
                new[target] = candidate
        best.append(new)
    return best


def exhaustive():
    units = 4
    packs = list(range(1,1 << units))
    covers = subset_covers(units)
    prices = list(product((1,7),repeat=units))
    opens = [sum(1 << p for p,mask in enumerate(packs) if mask & (1 << u)) for u in range(units)]
    checked = comparisons = joint = 0
    for cuts in range(1 << (units-1)):
        ends = [i+1 for i in ids(cuts)]+[units]
        sizes = [hi-lo for lo,hi in zip([0,*ends[:-1]],ends,strict=True)]
        costs = {}
        # Libraries with equal unit-incidence vectors and peak budget have the same weighted price.
        for lib, options in enumerate(covers):
            q = [options[(1 << end)-1] for end in ends]
            if min(q) < 0:
                continue
            budget = max(k.bit_count() for k in q)
            vector = tuple((lib & col).bit_count() for col in opens)
            if vector not in costs or budget < costs[vector]:
                costs[vector] = budget
            if lib % 37 == 0:
                compare(sizes,packs,[tuple(ids(k)) for k in q])
                checked += 1
        for weights in prices:
            block_weight = tuple(sum(weights[hi-z:hi]) for hi,z in zip(ends,sizes,strict=True))
            for j in range(1,len(sizes)+1):
                actual = min(sum(w*n for w,n in zip(weights,v,strict=True)) for v,h in costs.items() if h <= j)
                expect, _ = weighted_optimum(block_weight,j)
                assert actual == expect
                if len(sizes) == units and len(set(weights)) == 1:
                    assert actual == weights[0]*uniform_cost(units,j)
                comparisons += 1
        for time, space in (((1,7,2,3),(7,1,3,2)), ((0,1,0,5),(5,0,0,1)), ((1,)*units,(0,)*units)):
            grouped = [tuple(sum(series[hi-z:hi]) for hi,z in zip(ends,sizes,strict=True)) for series in (time,space)]
            for j in range(1,len(sizes)+1):
                prices_available = {(sum(x*w for x,w in zip(v,time)),sum(x*w for x,w in zip(v,space)))
                                    for v,h in costs.items() if h <= j}
                first = {}
                for t,b in prices_available:
                    first[t] = min(b,first.get(t,b))
                pareto = {(t,b) for t,b in first.items() if all(ot >= t or ob > b for ot,ob in first.items())}
                plans = schedules(*grouped,j)
                assert plans.keys() == pareto
                for i,series in enumerate(grouped):
                    assert weighted_optimum(series,j)[0] == min(pair[i] for pair in pareto)
                for price, starts in plans.items():
                    assert tuple(sum(sum(series[lo:hi]) for hi,lo in enumerate(starts,1))
                                 for series in grouped) == price
                joint += 1
    return dict(distinct_libraries=len(covers),birth_partitions=1 << (units-1),
                arbitrary_library_optima=comparisons,exact_resource_frontiers=joint,dominated_schedules=checked)


def irregular():
    rng = Random(239)
    returns = 0
    for _ in range(1000):
        n = rng.randrange(2,28)
        sizes = [rng.randrange(1,5) for _ in range(n)]
        packs, queries = [], []
        for t, end in enumerate(accumulate(sizes)):
            full = (1 << end)-1
            chosen = rng.sample(range(len(packs)),min(rng.randrange(1,6),len(packs)))
            current = 0
            for p in chosen:
                current |= packs[p]
            for _ in range(rng.randrange(5)):
                mask = rng.getrandbits(end) or 1
                chosen.append(len(packs))
                packs.append(mask)
                current |= mask
            if current != full:
                chosen.append(len(packs))
                packs.append((full ^ current) | (full & rng.getrandbits(end)))
            if t >= 2:
                returns += bool((set(chosen) & set(queries[t-2]))-set(queries[t-1]))
            queries.append(chosen)
        compare(sizes,packs,queries)
    assert returns
    return returns


if __name__ == "__main__":
    assert schedules((100,1,1),(1,100,1),2).keys() == {(103,202),(202,103)}
    report = exhaustive()
    report.update(randomized_schedules=1000,observed_free_reuses=irregular())
    print(json.dumps(report,indent=2))
