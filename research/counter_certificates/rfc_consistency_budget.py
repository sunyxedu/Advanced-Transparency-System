"""Invert the exact direct-hash consistency frontier at an arbitrary all-checkpoint horizon."""

from dataclasses import dataclass
from fractions import Fraction

from packed_digit_runs import require
from rfc_consistency_cache import all_depths
from vindex_history import uint


def popcounts_through(horizon):
    require(uint(horizon), 'invalid RFC horizon')
    counts = [0]*(horizon.bit_length()+1)
    fixed = 0
    for h in reversed(range(horizon.bit_length())):
        if horizon & (1 << h):
            choices = 1
            for k in range(h+1):
                counts[fixed+k] += choices
                choices = choices*(h-k)//(k+1)
            fixed += 1
    counts[fixed] += 1
    counts[0] -= 1
    return tuple(counts)


@dataclass(frozen=True)
class Budget:
    ratio: Fraction
    digests: int
    mirror_joins: int


def exact_cost(histogram, ratio, allowance):
    stored = joins = 0
    for s,count in enumerate(histogram):
        if count:
            depths = all_depths(s,ratio,allowance)
            if depths:
                stored += count*len(depths)
                joins += count*(s-1-depths[0])
    return Budget(ratio,stored,joins)


def minimum_ratio(horizon, digest_budget, *, mirror_joins=None, allowance=0):
    require(type(digest_budget) is int and digest_budget>=0 and uint(allowance)
            and (mirror_joins is None or (type(mirror_joins) is int and mirror_joins>=0)), 'invalid archive budget')
    histogram = popcounts_through(horizon)
    largest = max((s for s,n in enumerate(histogram) if n), default=0)
    ratios = {Fraction(0)}
    for j in range(1,largest-1):
        q = 1 if j==1 else j+1
        for distance in range(allowance+1,largest-j):
            ratios.add(Fraction(distance-allowance,q))
    choices = sorted(ratios)
    low, high = 0, len(choices)-1
    while low < high:
        mid = (low+high)//2
        cost = exact_cost(histogram,choices[mid],allowance)
        if cost.digests<=digest_budget and (mirror_joins is None or cost.mirror_joins<=mirror_joins):
            high = mid
        else:
            low = mid+1
    return exact_cost(histogram,choices[low],allowance)
