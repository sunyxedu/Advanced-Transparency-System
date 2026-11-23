"""Check greedy determinant isolation against every feasible term of tiny laminar minors."""

from itertools import combinations, permutations
from random import Random

from check_laminar_window_repair import example
from laminar_power_repair import Powers, greedy_minor
from laminar_window_repair import Demand


def check_minors():
    rng = Random(614720)
    total = infeasible = 0
    for trial in range(48):
        n = rng.randint(2, 7)
        queue = [(0, n)]
        ds = []
        while queue:
            lo, hi = queue.pop()
            if rng.randrange(3) or not ds:
                ds.append(Demand(lo, hi, rng.randint(0, min(4, hi - lo))))
            if hi-lo > 1:
                middle = rng.randrange(lo + 1, hi)
                queue.extend([(lo, middle), (middle, hi)])
        layout = Powers(n, ds)
        bound = layout.integer_bound(1 << 256)
        for a, b in combinations(layout.rows, 2):
            if max(a.lo, b.lo) < min(a.hi, b.hi):
                assert a.weight != b.weight
                if (a.lo, a.hi) != (b.lo, b.hi):
                    assert (a.weight < b.weight) == (a.lo <= b.lo and a.hi >= b.hi)
        for k in range(1, min(4, len(layout.rows)) + 1):
            for rows in combinations(layout.rows, k):
                for cols in combinations(range(n), k):
                    costs = []
                    for assignment in permutations(cols):
                        if all(row.lo <= col < row.hi for row, col in zip(rows, assignment)):
                            cost = sum(row.weight * (col-row.lo) for row, col in zip(rows, assignment))
                            costs.append((cost, assignment))
                    chosen = greedy_minor(rows, cols)
                    if not costs:
                        assert chosen is None
                        infeasible += 1
                    else:
                        costs.sort()
                        assert chosen == costs[0][1]
                        assert len(costs) == 1 or costs[0][0] < costs[1][0]
                        assert len(costs) == 1 or costs[-1][0] > costs[-2][0]
                        normalized = 0
                        for degree, assignment in costs:
                            inversions = sum(a > b for a, b in combinations(assignment, 2))
                            magnitude = 1 << (degree - costs[0][0])
                            normalized += -magnitude if inversions % 2 else magnitude
                        assert normalized % 2 == 1
                        if any(k == d and all(span[0] <= r.lo and r.hi <= span[1] for r in rows)
                               for span, d in layout.requirements.items()):
                            assert abs(normalized) <= bound
                        total += 1
        # Independent column matching verifies every retained local demand.
        for span, d in layout.requirements.items():
            for cols in combinations(range(*span), d):
                assert any(greedy_minor(rows, cols) is not None for rows in combinations(layout.local(span), d))
    return total, infeasible


if __name__ == '__main__':
    p = Powers(16, example())
    p64 = 0xffffffff00000001
    assert p.integer_bound(p64) == 13 << 60 < p64
    stronger = Powers(4, [Demand(0, 4, 2), Demand(0, 3, 1), Demand(0, 2, 2), Demand(3, 4, 1)])
    assert stronger.plan.installed[0, 4] == 0 and stronger.requirements[0, 3] == 2
    print('minor checks', check_minors(), 'strict 16-word degree bounds', p.degree_bounds(),
          'integer bound', p.integer_bound(p64))
