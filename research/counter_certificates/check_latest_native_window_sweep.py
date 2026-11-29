"""Compare every latest-raw operand with explicit stock proofs on short issued histories."""

from bisect import bisect_left
from collections import defaultdict
from fractions import Fraction
from random import Random

from all_key_raw_windows import compile_rates
from check_all_key_raw_windows import enumerate_rates
from latest_native_window_sweep import latest_rates
from raw_rfc_lifetimes import RawPlan


def check_instance(plan, posts, profiles, weights, *, compare_previous):
    got, stats = latest_rates(plan, posts, profiles, key_weights=weights)
    direct = [0] * len(got)
    returned = [0] * plan.n
    joins = nonempty = lookups = 0
    for key, seq in posts.items():
        mass = 1 if weights is None else weights[key]
        scaled = [(e, lo, hi, w * mass) for e, lo, hi, w in profiles]
        rates, joined, present, count = enumerate_rates(plan, {key: seq}, [], scaled)
        for v, value in enumerate(rates):
            direct[v] += value
        for _, lo, hi, rate in scaled:
            i = bisect_left(seq, hi) - 1
            if i >= 0 and seq[i] >= lo:
                returned[seq[i]] += rate
        joins += joined
        nonempty += present
        lookups += count
    assert got == direct
    assert stats['returned'] == returned
    assert stats['nonempty'] == nonempty and stats['fixed_outer'] == joins
    if compare_previous:
        previous, old_meta = compile_rates(plan, posts, [], profiles)
        assert got == previous and old_meta['returned'] == returned
        assert old_meta['nonempty'] == nonempty and old_meta['fixed_outer'] == joins
    return lookups


def check():
    rng = Random(298431)
    tried = lookups = 0
    empty = RawPlan([], [])
    assert latest_rates(empty, {}, [])[0] == []
    for n in range(1, 40):
        dates = sorted({n, *rng.sample(range(1, n + 1), min(n, 9))})
        posts = defaultdict(list)
        for i in range(n):
            for key in rng.sample(range(6), rng.randrange(6)):
                posts[key].append(i)
        profiles = []
        for e, stop in enumerate(dates):
            endpoints = list(range(stop + 1))
            pairs = ([(lo, hi) for lo in endpoints for hi in range(lo, stop + 1)] if n <= 9 else
                     [(0, stop), (stop, stop), *[sorted(rng.choices(endpoints, k=2)) for _ in range(9)]])
            for lo, hi in pairs:
                profiles.append((e, lo, hi, rng.randrange(4)))
        rng.shuffle(profiles)
        unique = RawPlan([str(p).encode() for p in range(n)], dates)
        shared = RawPlan([bytes([p % 2]) for p in range(n)], dates)
        weights = {k: Fraction(k % 4, k + 1) for k in posts}
        for plan, mass, previous in ((unique, None, True), (shared, None, False), (shared, weights, False)):
            lookups += check_instance(plan, posts, profiles, mass, compare_previous=previous)
            tried += 1
    print(tried, 'latest-window calendars including repeated source bytes;', lookups, 'registered-name proofs')


if __name__ == '__main__':
    check()
