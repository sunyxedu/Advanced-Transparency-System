"""Compare the joint rolling/Merkle planner to explicit enumeration of every disclosure."""

from itertools import groupby
from rolling_window_plan import plan


def runs(bits):
    return tuple((ids[0][0], ids[-1][0] + 1)
                 for flag, group in groupby(enumerate(bits), lambda item: item[1])
                 if (ids := list(group)) and flag)


def tariff(bits):
    n = len(bits)
    stretches = runs(bits)
    if not stretches:
        return 0
    known = {i for a, b in stretches for i in range(max(0, a-1), b)}
    anchors = {b-1 for a, b in stretches}

    def words(lo, hi):
        if not any(lo <= i < hi for i in anchors):
            return int(any(i not in known for i in range(lo, hi)))
        if hi == lo + 1:
            return 0
        mid = lo + (1 << ((hi-lo-1).bit_length()-1))
        return words(lo, mid) + words(mid, hi)

    return 72 * sum(bits) + sum(16 + 32 * (a != 0) for a, b in stretches) + 32 * words(0,n)


def audit():
    cases = 0
    for n in range(1, 12):
        masks = [[(mask >> i) & 1 for i in range(n)] for mask in range(1 << n)]
        costs = list(map(tariff, masks))
        # Every optional bit can be either zero or one.
        best = costs[:]
        for i in range(n):
            for mask in range(1 << n):
                best[mask] = min(best[mask], best[mask | (1 << i)])
        for mask, bits in enumerate(masks):
            fixed = plan(n, runs(bits), widen=False)
            joint = plan(n, runs(bits))
            assert (fixed.cost, fixed.runs) == (costs[mask], runs(bits))
            selected = [any(a <= i < b for a,b in joint.runs) for i in range(n)]
            assert all(x <= y for x,y in zip(bits,selected))
            assert tariff(selected) == joint.cost == best[mask]
            cases += 1
    for h in (4, 7, 12, 26, 40, 60):
        n = (1 << h) + 1
        lo, hi = n-3, n-1
        fixed, joint = [plan(n, [(lo,hi)], widen=value) for value in (False,True)]
        assert fixed.cost >= 32*(h-2) and joint.cost <= 296 and joint.tables <= 6*h+8
    print(cases, 'exact optimum and fixed selections; six power-of-two boundary families')


if __name__ == '__main__':
    audit()
