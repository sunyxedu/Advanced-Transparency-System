"""Verify split native lower bounds and all feasible solutions by independent subset enumeration."""

from itertools import combinations
from random import Random

from check_native_complete_block_cache import chronology
from native_fringe_work_bound import bounded
from native_fringe_price_split import split_bound
from native_point_cache_gain import Jobs
from verify_native_storage_bound import check


def test():
    rng = Random(46021)
    trials = 0
    strict = 0
    for n in range(4, 15):
        for dates in ([n], sorted({n, *range(3, n, 3)})):
            edges, roots, spans = chronology(dates)
            full = [v for v, (_, w) in enumerate(spans) if not w & (w - 1)]
            rest = sorted(set(range(len(edges))) - set(full))
            order = full + rest
            ids = {original: v for v, original in enumerate(order)}
            paid = {ids[v] for v in roots}
            jobs = Jobs([tuple(ids[c] for c in edges[v]) for v in order], [ids[v] for v in roots],
                        weights=[rng.randint(1, 8) for _ in order], scale_points=True)
            native = sorted(set(range(len(order))) - paid)
            for k in range(1, 4):
                actual = min(jobs.cost(paid | set(words)) for words in combinations(native, k))
                for q, d in ((3, 2), (37, 5)):
                    lower, upper, selected, _ = bounded(jobs, len(full), paid, k, q, d)
                    assert lower <= actual * d <= upper * d
                    assert len(selected) <= k and upper == jobs.cost(selected | paid)
                    shadow, scale, stats = split_bound(jobs, len(full), paid, k, q, d, depth=4, rounds=6, witness=True)
                    assert lower * scale <= shadow * d and shadow <= actual * scale
                    cert = stats["witness"]
                    cert["scaled_lower"] = str(shadow)
                    assert check(jobs, len(full), paid, cert) * scale == shadow
                    trials += 1
                    strict += lower < actual * d
    print(trials, "global arbitrary-word bounds matched exhaustive inequalities;", strict, "strict relaxations")


if __name__ == "__main__":
    test()
