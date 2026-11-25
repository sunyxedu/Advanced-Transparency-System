"""Compare exact weighted native retention with a labelled-subset oracle, including arbitrary integer fees."""

from fractions import Fraction
from itertools import combinations_with_replacement, product
from random import Random
import sys
from unittest.mock import patch

import native_retention_flow as flow


def feasible_masks(periods, budgets):
    for mask in product((0, 1), repeat=len(periods)):
        if all(sum(1 for (a, b), bit in zip(periods, mask) if not bit and a <= t <= b) <= limit
               for t, limit in enumerate(budgets)):
            yield mask


def check(periods, budgets, weights, feasible, seed=None):
    expected = min((sum(bits), -sum(w * b for w, b in zip(weights, bits))) for bits in feasible)
    kept, cert = flow.maximize_retained(periods, budgets, weights, seed=seed)
    assert (sum(kept), -sum(w * b for w, b in zip(weights, kept))) == expected
    assert flow.verify_primal(periods, budgets, weights, kept)["missing_counts"] == cert["missing_counts"]
    independent = flow.verify_optimality(periods, budgets, weights, kept, cert["potentials"])
    assert independent["exact_optimal"] and independent["dual_bound"] == cert["combined_cost"]
    assert flow.dual_bound(periods, budgets, weights, cert["potentials"]) == cert["combined_cost"]
    assert cert["exact_augmentations"] <= cert["exact_units"] <= len(periods)
    return cert


def rejected(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("invalid certificate or input was accepted")


def run():
    schedules = 0
    for dates in range(4):
        alphabet = [(a, b) for a in range(dates) for b in range(a, dates)]
        for n in range(4):
            for intervals in combinations_with_replacement(alphabet, n):
                for budgets in product(range(3), repeat=dates):
                    candidates = list(feasible_masks(intervals, budgets))
                    for weights in product((0, 3), repeat=n):
                        check(intervals, budgets, weights, candidates, seed=candidates[-1])
                        schedules += 1

    rng = Random(84137)
    for i in range(500):
        e = rng.randrange(1, 6)
        p = [(a, rng.randrange(a, e)) for a in [rng.randrange(e) for _ in range(rng.randrange(9))]]
        b = [rng.choice((0, 1, 3, 5, 10**200)) for _ in range(e)]
        w = [rng.randrange(4) * (1 << 160) + rng.randrange(11) for _ in p]
        possible = list(feasible_masks(p, b))
        check(p, b, w, possible, seed=rng.choice(possible) if i % 2 else None)
        schedules += 1

    # Marginal differences deep below a double's resolution are decisive.
    # All intervals share a date, so the exact answer keeps the largest 76.
    big = 1 << 20000
    w = [big * (i // 51) + i % 51 for i in range(151)]
    rng.shuffle(w)
    p, b = [(0, 0)] * len(w), [75]
    with patch.object(flow, "_lp_start", return_value=([0, 0], "poor-test-seed")):
        keep, cert = flow.maximize_retained(p, b, w)
        assert cert["exact_augmentations"] and cert["retained_weight"] == sum(sorted(w)[75:])
    assert flow.verify_optimality(p, b, w, keep, cert["potentials"])["exact_optimal"]
    original = flow.maximize_retained(p, b, w)[1]
    assert original["retained_weight"] == cert["retained_weight"]
    assert flow.maximize_retained(p, b, w, use_lp=False)[1]["retained_weight"] == cert["retained_weight"]

    # A real optimal vertex can have a floating dual with enormous independent
    # component offsets. The exact span normalization must still certify it.
    separate, budgets = [(0, 0)] * 40 + [(2, 2)] * 40, [20, 0, 20]
    charges = list(range(40)) * 2
    witness = [int(w >= 20) for w in charges]
    with patch.object(flow, "_lp_start", return_value=([0, 19, big, big + 19], "test-disconnected-offsets")):
        kept, money = flow.maximize_retained(separate, budgets, charges, seed=witness)
    assert kept == bytearray(witness) and money["exact_units"] == 0
    assert max(money["potentials"]) - min(money["potentials"]) < big
    grouped, charges = [(0, 1)] * 15, [8] * 15
    kept, info = flow.maximize_retained(grouped, [4, 12], charges)
    assert info["group_count"] == 1 and sum(kept) == 11 and kept == bytearray([0] * 4 + [1] * 11)
    assert flow.maximize_retained(iter(grouped), iter([4, 12]), iter(charges))[0] == kept

    p, b, w = [(0, 0), (0, 0)], [1], [1, 10]
    good, checked = flow.maximize_retained(p, b, w)
    rejected(lambda: flow.verify_optimality(p, b, w, [1, 0], checked["potentials"]))
    rejected(lambda: flow.verify_optimality(p, b, w, good, [0, 0]))
    rejected(lambda: flow.verify_optimality(p, b, w, good, [0]))
    rejected(lambda: flow.verify_primal(p, b, w, [0, 0]))
    rejected(lambda: flow.maximize_retained(p, b, w, seed=[0, 0]))
    rejected(lambda: flow.maximize_retained([(1, 0)], [0, 1], [1]))
    rejected(lambda: flow.maximize_retained([(0, 1)], [1], [1]))
    rejected(lambda: flow.maximize_retained(p, [-1], w))
    rejected(lambda: flow.maximize_retained(p, b, [1, -1]))
    rejected(lambda: flow.maximize_retained(p, b, [1, Fraction(3, 2)]))
    rejected(lambda: flow.maximize_retained(p, b, [1]))
    rejected(lambda: flow.verify_primal(p, b, w, [2, 0]))
    # An uncapped original budget leaves a reverse residual time arc even
    # when every existing interval is omitted. Dropping that arc is unsound.
    rejected(lambda: flow.verify_optimality([(0, 0)], [10**100], [0], [0], [1, 0]))
    print(schedules, "exhaustive or randomized labelled instances;",
          cert["exact_augmentations"], "exact augmentations with weights over 20,000 bits; 13 rejections")


def scale():
    """Throughput on genuine projected intervals with fixed synthetic fees, independent of query selection."""
    import json
    from pathlib import Path
    import resource
    from time import perf_counter
    from check_vindex_dated_storage import LARGE, OLD
    from check_vindex_lifetime_cache import NAMES
    from vindex_dated_plan import NativePlan
    from vindex_lifetime_cache import native_lifetimes

    output = {}
    for case in ("sabre", "argon", "go49152", "go"):
        name = NAMES[case]
        plan = NativePlan(LARGE if case == "go" else OLD / name / "dated")
        _, _, periods = native_lifetimes(plan)
        budgets = [160 + (t * 37) % 109 for t in range(plan.epochs)]
        weights = [((i * 23917 + 41) % 1009) * (1 + b - a) for i, (a, b) in enumerate(periods)]
        start = perf_counter()
        kept, cert = flow.maximize_retained(periods, budgets, weights)
        solved = perf_counter()
        check = flow.verify_optimality(periods, budgets, weights, kept, cert["potentials"])
        end = perf_counter()
        assert check["retained_weight"] == cert["retained_weight"]
        record = dict(records=name, candidates=len(periods), epochs=plan.epochs,
                      solve_s=solved-start, verify_s=end-solved, peak_process_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      synthetic_fee_and_budgets=True)
        record.update({k:cert[k] for k in ("retained_count","retained_weight","group_count",
                                          "variable_groups","lp_seed","exact_augmentations","exact_units")})
        output[case] = record
        print(json.dumps(record), flush=True)
    path = Path("tmp/native-retention-flow-2026-11-25/corpora.json")
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(output, indent=2) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["--scale"]:
        scale()
    elif len(sys.argv) == 1:
        run()
    else:
        raise SystemExit("usage: check_native_retention_flow.py [--scale]")
