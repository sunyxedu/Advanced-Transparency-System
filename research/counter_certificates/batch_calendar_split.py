"""Native historical split planning for a joint distribution on release size and batch width."""

from dataclasses import dataclass
from fractions import Fraction

from calendar_split import fit_shared_prefixes
from packed_digit_runs import require


def budget_chords(histograms, maximum):
    """A sorted list of marginal gains for the convex piecewise-linear group objectives."""
    points = [0]
    while points[-1] < maximum:
        points.append(min(maximum, max(1, 2*points[-1])))
    segments = []
    for j, histogram in enumerate(histograms):
        if not histogram:
            continue
        def cost(slots):
            return sum(mass*width/(width+slots) for width,mass in histogram.items())
        previous = cost(0)
        for a,b in zip(points,points[1:]):
            current = cost(b)
            segments.append(((current-previous)/(b-a), j, a, b-a))
            previous = current
    return sorted(segments)


def invest_segments(segments, groups, budget):
    allocation = [0]*groups
    remaining = budget
    for _, j, start, width in segments:
        if not remaining:
            break
        require(allocation[j] == start, 'a group received a later chord before its predecessors')
        used = min(remaining,width)
        allocation[j] += used
        remaining -= used
    return allocation


@dataclass(frozen=True)
class BatchCalendarSplit:
    maximum: int
    budget: int
    investment: tuple
    addresses: frozenset

    @classmethod
    def build(cls, profiles, budget):
        require(type(budget) is int and budget >= 0, 'invalid auxiliary digest quota')
        histograms, ends = [], []
        maximum = 0
        for n, r, mass in profiles:
            require(type(n) is int and type(r) is int and 1 <= r <= n//2,
                    'expected a positive batch width at most half of the tree')
            mass = Fraction(mass)
            require(mass >= 0, 'negative query mass')
            maximum = max(n, maximum)
            while len(ends) < n.bit_length():
                ends.append(0)
                histograms.append({})
            if mass:
                j = n.bit_length()-1
                width = 1 << (r.bit_length()-1)
                group = histograms[j]
                group[width] = group.get(width,0) + (1 << j)*mass
                ends[j] = max(ends[j], n)
        require(any(ends), 'empty positive-mass query population')
        segments = budget_chords(histograms, 4*min(budget,2*maximum))
        investment, addresses = fit_shared_prefixes(ends, maximum, budget,
            lambda b: invest_segments(segments,len(ends),b))
        return cls(maximum,budget,investment,addresses)
