"""Integer checks for ordered interval proofs charged by a power of their input arity."""

from fractions import Fraction
from functools import cache
from itertools import combinations_with_replacement
import json
from math import comb

from prefix_proof_schedule import Profile


def exponent(power, depth):
    return Fraction(power**depth, power**depth-(power-1)**depth)


def fan_in(size, power, depth):
    """Round the balancing point up using exact integer comparisons."""
    exp = exponent(power, depth)/power
    target = size**exp.numerator
    lo, hi = 1, size
    while lo < hi:
        mid = (lo+hi)//2
        if mid**exp.denominator < target:
            lo = mid+1
        else:
            hi = mid
    return lo


@cache
def balanced_cost(size, power, depth):
    direct = size**power
    if size == 1 or depth == 1:
        return direct
    arity = fan_in(size, power, depth)
    short, longer = divmod(size, arity)
    cost = arity**power + (arity-longer)*balanced_cost(short, power, depth-1)
    if longer:
        cost += longer*balanced_cost(short+1, power, depth-1)
    return min(direct, cost)


def all_integer_optima(n, power, depth):
    """Independent min-plus enumeration of every ordered split, including unequal children."""
    previous = [size**power for size in range(n+1)]
    rows = [previous]
    for _ in range(1, depth):
        best = previous.copy()
        # Initially exactly one child can cover any positive length.
        parts = previous
        for arity in range(2, n+1):
            expanded = [None]*(n+1)
            for size in range(arity, n+1):
                expanded[size] = min(parts[size-last]+previous[last]
                                     for last in range(1, size-arity+2))
                best[size] = min(best[size], arity**power+expanded[size])
            parts = expanded
        previous = best
        rows.append(best)
    return rows


def check_lower_bound(work, ticks, pieces, power, depth):
    a = exponent(power, depth)
    assert work**a.denominator * pieces**(a.numerator-a.denominator) >= ticks**a.numerator


def all_cuts(horizon, limit, power, depth):
    assert 2*horizon.bit_length()+2 <= limit <= horizon
    target = (2*horizon+limit-1)//limit
    block = 1 << (target-1).bit_length()
    profile = Profile(block)
    work = 0
    costs = []
    peak_count = 0
    for stop in range(1, horizon+1):
        span = profile.source(stop)
        cost = balanced_cost(span.stop-span.start, power, depth)
        costs.append(cost)
        work += cost
        # Construct the reader's cover independently by taking full blocks, then
        # the largest remaining aligned interval from left to right.
        start = 0
        pieces = witness_work = 0
        while start < stop:
            left = stop-start
            size = min(block, 1 << (left.bit_length()-1))
            end = start+size
            assert profile.source(end).start == start
            witness_work += costs[end-1]
            pieces += 1
            start = end
        peak_count = max(pieces, peak_count)
        assert pieces <= limit and witness_work <= work
        check_lower_bound(witness_work, stop, pieces, power, depth)
    # Exact work from the multiplicity of each sealed size, independent of the loop.
    expected = 0
    size = 1
    while size <= min(block, horizon):
        count = horizon//size
        if size < block:
            count -= horizon//(2*size)
        expected += count*balanced_cost(size, power, depth)
        size *= 2
    assert work == expected
    return peak_count


def ratio_count(variables, degree):
    total = 0
    for mass in range(1, degree+1):
        for left in range(1, min(variables, mass)+1):
            for right in range(1, min(variables-left, mass)+1):
                total += (comb(variables, left)*comb(variables-left, right)*
                          comb(mass-1, left-1)*comb(mass-1, right-1))
    return total


def enumerated_ratios(variables, degree):
    ratios = set()
    for mass in range(1, degree+1):
        powers = [tuple(indices.count(i) for i in range(variables))
                  for indices in combinations_with_replacement(range(variables), mass)]
        for num in powers:
            for den in powers:
                if num != den:
                    ratios.add(tuple(a-b for a, b in zip(num, den)))
    return len(ratios)


def check():
    checked_optima = checked_cuts = ratio_cases = 0
    for power in (2, 3, 4):
        for depth, optima in enumerate(all_integer_optima(41, power, 4), 1):
            for size, optimal in enumerate(optima[1:], 1):
                check_lower_bound(optimal, size, 1, power, depth)
                assert optimal <= balanced_cost(size, power, depth) <= size**power
                checked_optima += 1
            for horizon in (64, 217, 512, 1025):
                for limit in (2*horizon.bit_length()+2, horizon//2, horizon):
                    all_cuts(horizon, limit, power, depth)
                    checked_cuts += horizon
    for variables in range(1, 10):
        for degree in (1, 2, 3):
            exact = enumerated_ratios(variables, degree)
            assert ratio_count(variables, degree) == exact
            if variables >= 2*degree:
                assert exact >= comb(variables, degree)*comb(variables-degree, degree)
            ratio_cases += 1
    assert exponent(4, 3) == Fraction(64, 37)
    return dict(integer_optima=checked_optima, original_cuts=checked_cuts,
                symbolic_setup_counts=ratio_cases, degree_two_setup_at_256=ratio_count(256, 2))


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
