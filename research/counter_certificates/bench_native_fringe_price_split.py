"""Validate a native all-position storage lower bound against the real archive's feasible hard quota."""

import argparse
from fractions import Fraction
import json
import os
from time import process_time

from bench_native_block_price import OUT, problem
from check_matched_vindex_pages import save_report
from native_fringe_price_split import split_bound
from packed_digit_runs import require


def run(case, core, depth, rounds):
    os.sched_setaffinity(0, {core})
    _, _, _, _, _, plan, _, jobs, _, paid, _, _, _, _, scale, _ = problem(case, False, True)
    area = OUT / case
    old = json.loads((area / "hard-quota-guard-0" / "certificate.json").read_bytes())
    solution = json.loads((area / "unrestricted-bounds" / "result.json").read_bytes())
    start = process_time()
    value, denominator, stats = split_bound(jobs, plan.perfect_count, paid, old["quota"],
                                           old["search"]["price_num"], old["search"]["price_den"],
                                           depth=depth, rounds=rounds)
    cost = int(solution["native_cost"])
    require(Fraction(solution["lower"]) <= Fraction(value, denominator) <= cost,
            "dual prices fell outside the prior certificate or above a real cache")
    report = dict(case=case, depth=depth, rounds=len(stats["trajectory"]), copies=stats["clones"],
                  original_variables=stats["distinct_originals"], quota=old["quota"], scale=str(scale),
                  lower=str(Fraction(value, denominator)), upper=str(cost),
                  lower_expected=float(Fraction(value, denominator * scale)), upper_expected=cost / scale,
                  known_relative_gap=float(Fraction(cost * denominator - value, value)),
                  cpu_s=process_time() - start,
                  progression=[[float(Fraction(lb, denominator * scale)), active] for lb, active in stats["trajectory"]])
    save_report(area / "unrestricted-bounds" / f"price-split-{depth}-{rounds}.json", report)
    print(case, depth, rounds, report["lower_expected"], report["upper_expected"], report["cpu_s"], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    p.add_argument("--depth", type=int, default=4)
    p.add_argument("--rounds", type=int, default=32)
    a = p.parse_args()
    run(a.case, a.core, a.depth, a.rounds)
