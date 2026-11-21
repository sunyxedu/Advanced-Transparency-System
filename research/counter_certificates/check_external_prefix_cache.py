"""Compare cache counts to event expansion, all small cache choices, and actual restored certificates."""

from dataclasses import asdict
from itertools import combinations
import json

import external_prefix_caps as caps
from external_prefix_cache import Cost, costs, floor_sum


def expanded(n, ratio):
    requested = regenerated = replayed = jobs = retained = 0
    for t in range(1, n+1):
        size = t & -t
        retained = (t+ratio-1)//ratio
        requested += size
        if size > retained:
            regenerated += size-retained
            replayed += t-retained
            jobs += 1
    return Cost(requested, regenerated, replayed, jobs, retained)


def optimum(n, cap):
    needed = set(range(n-(n & -n), n))
    candidates = (needed-set(stored) for stored in combinations(range(n), cap))
    return min((len(missing), max(missing, default=-1)+1) for missing in candidates)


def main():
    sums = horizons = selections = 0
    for n in range(7):
        for m in range(1, 14):
            for a in range(19):
                for b in range(15):
                    assert floor_sum(n, m, a, b) == sum((a*i+b)//m for i in range(n))
                    sums += 1
    for n in range(160):
        for r in range(1, n+5):
            assert costs(n, r) == expanded(n, r)
            horizons += 1
    for n in range(1, 13):
        for cap in range(1, n+1):
            size = n & -n
            assert optimum(n, cap) == (max(0, size-cap), n-cap if size > cap else 0)
            selections += 1

    ctx = caps.hashed(b"cache fixture")
    initial = caps.hashed(b"empty checked state")
    originals = []
    full = caps.Archive(ctx, initial)
    regenerated = replayed = jobs = 0
    wrong = False
    def recover(begin, end):
        nonlocal regenerated, replayed, jobs
        regenerated += end-begin
        replayed += end
        jobs += 1
        for span, raw in originals[begin:end]:
            yield span, (b"changed original" if wrong else raw)
    small = caps.Archive(ctx, initial, cache_ratio=11, restore=recover)
    retries = 0
    for n in range(1, 130):
        body = n.to_bytes(4, "big")
        after = caps.hashed(b"advance", full.tip, body)
        originals.append((caps.Span(n-1, n, full.tip, after), body))
        full.append(after, body)
        if n == 64:
            before = small.publish()
            totals = regenerated, replayed, jobs
            wrong = True
            try:
                small.append(after, body)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted a different restored oracle")
            assert small.publish() == before and small.count == n-1
            regenerated, replayed, jobs = totals
            wrong = False
            retries += 1
        small.append(after, body)
        assert small.publish() == full.publish()
        exact = costs(n, 11)
        assert (regenerated, replayed, jobs, len(small.cached)) == (
            exact.regenerated, exact.replayed, exact.replay_jobs, exact.retained)
    return dict(floor_sums=sums, horizons=horizons, independent_cache_optima=selections,
                byte_identical_prefixes=full.count, rejected_and_retried=retries,
                trillion_atom_example=asdict(costs(10**12, 128)))


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True))
