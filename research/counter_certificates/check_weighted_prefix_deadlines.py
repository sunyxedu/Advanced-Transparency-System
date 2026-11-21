"""Check arbitrary batch deadlines against every immutable subset library on four units."""

import json
from itertools import product
from random import Random

from check_prefix_library import subset_covers
from prefix_certification_delay import delayed_cost, weighted_deadlines
from prefix_compaction_cost import weighted_optimum


def replay(weights, slots, deadlines, answer):
    price, intervals = answer
    stack = []
    previous = 0
    computed = 0
    for start, stop in intervals:
        assert 0 <= start <= previous < stop <= len(weights)
        while stack and stack[-1][0] >= start:
            stack.pop()
        assert (stack[-1][1] if stack else 0) == start
        stack.append((start, stop))
        assert len(stack) <= slots
        assert all(stop <= deadlines[t] for t in range(previous, stop))
        computed += sum(weights[start:stop])
        previous = stop
    assert previous == len(weights) and price == computed


def library_costs(units, prices):
    # A signature specifies minimum references for each required exact prefix and latest release.
    # All prefixes may contain arbitrary optional extra units before the release deadline.
    pairs = [(cut, due) for cut in range(1, units + 1) for due in range(cut, units + 1)]
    supports = [[(1 << cut) - 1 | (extra << cut) for extra in range(1 << (due - cut))]
                for cut, due in pairs]
    containing = [sum(1 << (mask - 1) for mask in range(1, 1 << units) if mask & (1 << index))
                  for index in range(units)]
    signatures = {}
    for family, answers in enumerate(subset_covers(units)):
        if answers[-1] < 0:
            continue
        refs = [used.bit_count() if used >= 0 else units + 1 for used in answers]
        signature = tuple(min(refs[mask] for mask in options) for options in supports)
        incidence = [(family & column).bit_count() for column in containing]
        costs = [sum(w * n for w, n in zip(weights, incidence, strict=True)) for weights in prices]
        if signature in signatures:
            costs = list(map(min, signatures[signature], costs))
        signatures[signature] = costs
    return dict(zip(pairs, range(len(pairs)), strict=True)), signatures


def all_small():
    units = 4
    prices = ((1, 1, 1, 1), (0, 3, 0, 7), (3, 1, 4, 1), (8, 1, 1, 2), (0, 0, 0, 0))
    pair_index, signatures = library_costs(units, prices)
    comparisons = 0
    for mask in range(1 << (units - 1)):
        ends = [i for i in range(1, units) if mask & (1 << (i - 1))] + [units]
        count = len(ends)
        ranges = list(zip([0, *ends[:-1]], ends, strict=True))
        grouped = [[sum(values[lo:hi]) for lo, hi in ranges] for values in prices]
        for due in product(*(range(t, count + 1) for t in range(1, count + 1))):
            indices = [pair_index[end, ends[deadline - 1]] for end, deadline in zip(ends, due, strict=True)]
            for slots in range(1, count + 1):
                feasible = [cost for sig, cost in signatures.items() if all(sig[i] <= slots for i in indices)]
                for weights, attainable in zip(grouped, zip(*feasible, strict=True), strict=True):
                    answer = weighted_deadlines(weights, slots, due)
                    assert answer[0] == min(attainable), (weights, slots, due, answer, attainable)
                    replay(weights, slots, due, answer)
                    comparisons += 1
    return comparisons, len(signatures)


def larger():
    random = Random(21817)
    totals = 0
    for count in range(20):
        for slots in range(1, 6):
            uniform = [1] * count
            for delay in range(5):
                due = [min(count, t + delay) for t in range(1, count + 1)]
                answer = weighted_deadlines(uniform, slots, due)
                replay(uniform, slots, due, answer)
                assert answer[0] == delayed_cost(count, slots, delay)
                totals += 1
            weights = [random.randrange(40) for _ in range(count)]
            immediate = list(range(1, count + 1))
            answer = weighted_deadlines(weights, slots, immediate)
            assert answer[0] == weighted_optimum(weights, slots)[0]
            replay(weights, slots, immediate, answer)
            due = [random.randint(t, count) for t in immediate]
            replay(weights, slots, due, weighted_deadlines(weights, slots, due))
            totals += 2
    return totals


def main():
    exact, signatures = all_small()
    checked = larger()
    for weights, due in (([1], []), ([-1], [1]), ([1, 1], [2, 1]), ([1], [2]), ([1], [True])):
        try:
            weighted_deadlines(weights, 1, due)
        except ValueError:
            pass
        else:
            raise AssertionError((weights, due))
    print(json.dumps(dict(unrestricted_weighted_optima=exact, library_signatures=signatures,
                          further_schedules=checked)))


if __name__ == '__main__':
    main()
