"""Compare the interval-stabbing planner with all admissible issuer schedules and all source tapes."""

from itertools import combinations
from random import Random

from check_semantic_cut_replay import answer
from semantic_cut_replay import Head, Tail, demand, positions
from semantic_cut_schedule import constraints, frontier, sparse_constraints, stab


def choices(dates):
    for size in range(len(dates) + 1):
        yield from combinations(dates, size)


def summary(bits, cuts, first):
    family = Head if first else Tail
    return tuple(family.of(bits & ((1 << t) - 1)) for t in cuts)


def check_swaps(first):
    examined = 0
    for n in range(1, 10):
        for bits in range(1 << n):
            old = summary(bits, range(1, n + 1), first)
            for i, j in combinations(range(n), 2):
                if ((bits >> i) ^ (bits >> j)) & 1 == 0:
                    continue
                other = bits ^ (1 << i) ^ (1 << j)
                other_samples = summary(other, range(1, n + 1), first)
                changed = [t for t, (x, y) in enumerate(zip(old, other_samples), 1) if x != y]
                if old[-1] == other_samples[-1]:
                    next_true = next(k for k in range(j + 1, n) if bits >> k & 1)
                    assert changed == list(range(i + 1, next_true + 1))
                else:
                    assert changed[-1] == n
                examined += 1
    return examined


def optimality(first):
    rng = Random(5632)
    checks = families = 0
    for n in range(1, 10):
        for _ in range(90):
            families += 1
            dates = [i for i in range(1, n) if rng.randrange(3)]
            actual = {k: rng.randrange(1 << n) for k in range(rng.randint(1, 3))}
            windows = {}
            for k in actual:
                seq = []
                for _ in range(3):
                    a = rng.randint(0, n)
                    seq.append((a, rng.randint(a, n), bool(rng.randrange(2))))
                windows[k] = seq
            rivals = {}
            for k, truth in actual.items():
                gold = [answer(truth, *q) for q in windows[k]]
                rivals[k] = [(v, (v ^ truth) & -(v ^ truth)) for v in range(1 << n)
                             if summary(v, [n], first) == summary(truth, [n], first)
                             and [answer(v, *q) for q in windows[k]] != gold]
            options = []
            for cut in choices(dates):
                penalty = max((low.bit_length() for k in actual for v, low in rivals[k]
                               if summary(v, cut, first) == summary(actual[k], cut, first)), default=0)
                options.append((len(cut), penalty))
            sensitive = {k: demand(x, windows[k]) for k, x in actual.items()}
            posts = {k: list(positions(x)) for k, x in actual.items()}
            assert sparse_constraints(n, posts, windows, first=first) == constraints(actual, sensitive, 0, first=first)
            plans = frontier(n, dates, posts, windows, first=first)
            for t in range(n + 1):
                plan = stab(constraints(actual, sensitive, t, first=first), dates)
                need = min((w for w, p in options if p <= t), default=None)
                assert (None if plan is None else len(plan)) == need
                checks += 1
            for w in range(len(dates) + 1):
                t, chosen = plans.plan(w)
                assert t == min(p for b, p in options if b <= w)
                assert len(chosen) == min(b for b, p in options if p <= t)
                for k in actual:
                    assert not any(low.bit_length() > t and summary(v, chosen, first) == summary(actual[k], chosen, first)
                                   for v, low in rivals[k])
                checks += 1
    return families, checks


if __name__ == "__main__":
    import json
    result = {}
    for first in (False, True):
        cases, checked = optimality(first)
        result["full" if first else "outer"] = dict(exact_swap_signatures=check_swaps(first),
                                                      multisource_families=cases, budget_queries=checked)
    large = 10 ** 15
    plans = frontier(4 * large, [large + 1], {0: [large, 3 * large]}, {0: [(0, 4 * large, False)]},
                     first=False)
    assert plans.plan(0) == (large + 1, []) and plans.plan(1) == (0, [large + 1])
    result["sparse_address_horizon"] = 4 * large
    print(json.dumps(result))
