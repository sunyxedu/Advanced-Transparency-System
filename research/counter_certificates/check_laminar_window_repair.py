"""Independent small combinatorial and finite-field checks for laminar noisy window broadcast."""

from functools import lru_cache
from itertools import combinations, product
from random import Random

from laminar_window_repair import Demand, Plan


def mask(lo, hi):
    return ((1 << (hi - lo)) - 1) << lo


def brute_support(plan):
    """Enumerate every possible witness, with no child dynamic program."""
    supports = {v: mask(*v) for v in plan.order}
    installed = {}
    for v in sorted(plan.order, key=lambda z: z[1] - z[0]):
        desc = [u for u in installed if v[0] <= u[0] and u[1] <= v[1]]
        best = 0
        w = supports[v]
        while w:
            if w.bit_count() <= plan.radii[v]:
                best = max(best, w.bit_count() - sum(installed[u] for u in desc if w & supports[u]))
            w = (w - 1) & supports[v]
        installed[v] = best
    return installed


def brute_subcube(plan):
    # A coordinate subcube is a clique exactly when none of its nonempty
    # difference supports is invisible to every demanding receiver.
    regions = [(mask(*v), r) for v, r in plan.radii.items()]
    safe = [True] * (1 << plan.size)
    for s in range(1, len(safe)):
        if not any(0 < (s & span).bit_count() <= r for span, r in regions):
            safe[s] = False
        bit = s
        while safe[s] and bit:
            b = bit & -bit
            safe[s] = safe[s ^ b]
            bit -= b
    return safe


def check_plans():
    rng = Random(78164)
    seen = 0
    for n in range(9):
        for trial in range(70):
            queue = [(0, n)] if n else []
            ds = []
            while queue:
                a, b = queue.pop()
                if rng.randrange(4):
                    ds.append(Demand(a, b, rng.randrange(b - a + 1), rng.randrange(3)))
                if b - a > 1:
                    split = rng.randrange(a + 1, b)
                    queue.extend([(a, split), (split, b)])
            ds.extend([Demand(0, 0), Demand(n, n, 4, 3)])
            if ds and trial % 2:
                d = rng.choice(ds)
                ds.append(Demand(d.lo, d.hi, rng.randrange(3), rng.randrange(3)))
            layout = Plan(n, ds)
            assert layout.installed == brute_support(layout)
            safe = brute_subcube(layout)
            witness = layout.clique()
            assert len(witness) == len(set(witness)) == layout.total
            assert safe[sum(1 << i for i in witness)]
            assert layout.total == max(i.bit_count() for i, valid in enumerate(safe) if valid)
            if trial % 5 == 0:
                equal = Plan(n, [Demand(d.lo, d.hi, 0, 1) for d in ds])
                for v, t in equal.installed.items():
                    unused = v[1] - v[0] - sum(b - a for a, b in equal.children[v])
                    assert t == min(unused, 2)
            seen += 1
    deep = Plan(1200, [Demand(0, i, 1) for i in range(1, 1201)])
    assert deep.total == 1200 and deep.clique() == tuple(range(1200))
    huge = Plan(10**12, [Demand(0, 10**12, 2), Demand(3, 9, 0, 1)])
    assert huge.total == 4 and len(huge.clique()) == 4
    try:
        Plan(5, [Demand(0, 3), Demand(2, 5)])
    except ValueError:
        pass
    else:
        raise AssertionError('accepted crossing windows')
    return seen


def best_partition_mds(plan):
    """Compare with the optimum over all disjoint-coordinate partition-MDS codes.

    Positions in one atom have exactly the same receiver membership. Enumerating every
    sub-multiset of atom counts therefore considers all blocks of every partition.
    """
    cuts = sorted({x for span in plan.radii for x in span})
    segments = [(a, b) for a, b in zip(cuts, cuts[1:])
                if any(a >= lo and b <= hi and d for (lo, hi), d in plan.radii.items())]
    receivers = [(tuple(lo <= a and b <= hi for a, b in segments), d)
                 for (lo, hi), d in plan.radii.items() if d]

    @lru_cache(None)
    def one(block):
        seen = [(sum(n for n, present in zip(block, member) if present), d)
                for member, d in receivers]
        saving = min(max(0, count - d) for count, d in seen if count)
        return sum(block) - saving

    @lru_cache(None)
    def best(remaining):
        if not any(remaining):
            return 0
        pivot = next(i for i, n in enumerate(remaining) if n)
        return min(one(part) + best(tuple(n - j for n, j in zip(remaining, part)))
                   for part in product(*(range(n + 1) for n in remaining)) if part[pivot])

    return best(tuple(b - a for a, b in segments))


def example():
    return [Demand(0, 16, 0, 2), Demand(0, 14, 0, 2), Demand(14, 16, 0, 1),
            Demand(0, 10, 0, 1), Demand(10, 14, 0, 1)]


if __name__ == '__main__':
    p = Plan(16, example())
    assert (p.total, best_partition_mds(p), sum(d.radius for d in p.demands)) == (8, 10, 14)
    print('independent plans', check_plans(), 'example', p.installed, 'nonlinear witness', p.clique())
