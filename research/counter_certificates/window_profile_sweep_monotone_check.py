"""Validate monotone full/latest algorithms against literal old RFC multiproofs."""

from bisect import bisect_left
from collections import defaultdict
from fractions import Fraction
from random import Random

from check_all_key_raw_windows import enumerate_rates
from raw_rfc_lifetimes import RawPlan
from window_profile_sweep_full import compile_full_rates
from window_profile_sweep_monotone import compile_monotone_rates


def literal(plan, posts, family, latest, weights):
    direct = [0] * len(plan.values)
    returned = [0] * plan.n
    joins = nonempty = queries = 0
    for key, seq in posts.items():
        if not seq:
            continue
        weight = 1 if weights is None else weights[key]
        full, final = ([], family) if latest else (family, [])
        counts, outer, names, calls = enumerate_rates(plan, {key: seq}, full, final)
        for v, count in enumerate(counts):
            direct[v] += weight * count
        joins += weight * outer
        nonempty += weight * names
        queries += calls
        for _, lo, hi, rate in family:
            left, right = bisect_left(seq, lo), bisect_left(seq, hi)
            first = max(left, right - 1) if latest else left
            for pos in seq[first:right]:
                returned[pos] += rate * weight
    return direct, dict(nonempty=nonempty, fixed_outer=joins, returned=returned), queries


def check():
    rng = Random(3980941)
    calendars = calls = 0
    for n in [*range(1, 36), 47, 63, 64, 65, 96, 127, 128, 129]:
        dates = sorted({1, n, *rng.sample(range(1, n + 1), min(n, 9))})
        plan = RawPlan([bytes([p % 3]) for p in range(n)], dates)
        posts = defaultdict(list)
        posts["never"] = []
        for p in range(n):
            for key in rng.sample(range(8), rng.randrange(6)):
                posts[key].append(p)
        weights = {k: Fraction(rng.randrange(7), rng.randrange(1, 4)) for k in posts}
        frontiers = [
            [(e, 0, stop, 1) for e, stop in enumerate(dates)],
            [(e, stop // 3, stop - stop // 7, 3) for e, stop in enumerate(dates)],
            [(e, stop, stop, 7) for e, stop in enumerate(dates)]]
        lo = hi = 0
        heterogeneous = []
        for e, stop in enumerate(dates):
            for _ in range(rng.randrange(1, 5)):
                hi = rng.randrange(hi, stop + 1)
                lo = rng.randrange(lo, hi + 1)
                heterogeneous.append((e, lo, hi, Fraction(rng.randrange(6), rng.randrange(1, 5))))
        frontiers.append(heterogeneous)
        for family in frontiers:
            for latest in (False, True):
                for law in (None, weights):
                    actual, stats = compile_monotone_rates(plan, posts, family, latest=latest, key_weights=law)
                    expected, info, queried = literal(plan, posts, family, latest, law)
                    assert actual == expected and all(stats[k] == v for k, v in info.items())
                    if not latest:
                        general, measured = compile_full_rates(plan, posts, family, key_weights=law)
                        assert general == actual and all(measured[k] == v for k, v in info.items())
                    calendars += 1
                    calls += queried
    print(calendars, "weighted monotone calendars;", calls, "literal native full/latest proofs")


if __name__ == "__main__":
    check()
