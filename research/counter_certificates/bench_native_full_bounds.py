"""Check all-location certificates and feasible historical words under the same raw budget and workload."""

import argparse
from bisect import bisect_right
from fractions import Fraction
import json
import os
from time import process_time

from bench_native_block_price import OUT, all_positions, problem
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from native_consistency_cache import enumerate_consistency
from native_fringe_work_bound import bounded
from packed_digit_runs import require
import raw_native_fringe_store as mixed
import raw_priced_runs as aligned


def measure(case, core):
    os.sched_setaffinity(0, {core})
    dates, _, _, _, _, plan, _, jobs, z, paid, _, _, eligible, _, scale, _ = problem(case, False, True)
    prior = OUT / case / "hard-quota-guard-0"
    result = json.loads((prior / "certificate.json").read_bytes())
    cached = aligned.Store(RAW / case, prior / "words.cache", dates, plan.roots)
    seed = set()
    try:
        for v in eligible:
            span = plan.span_size(v)
            site = plan._first[v] // span
            starts, ends, _ = cached.levels[span.bit_length() - 1]
            idx = bisect_right(starts, site) - 1
            if idx >= 0 and site < ends[idx]:
                seed.add(v)
    finally:
        cached.close()
    require(jobs.cost(paid | seed) == int(result["cost"]), "failed to reconstruct the certified aligned baseline")
    q, d = result["search"]["price_num"], result["search"]["price_den"]
    begin = process_time()
    lower, value, chosen, stats = bounded(jobs, plan.perfect_count, paid, result["quota"], q, d, seed=seed)
    elapsed = process_time() - begin
    counts, pairs = enumerate_consistency(plan, jobs.denominator, z)
    direct, peak, epoch, pos = all_positions(jobs, paid | chosen, plan, counts)
    require(direct == value, "the real positions and independent consistency pairs refute the candidate")
    folder = OUT / case / "unrestricted-bounds"
    files = mixed.write(folder, plan, chosen)
    summary = dict(case=case, budget=result["quota"], selected=len(chosen), stats=stats, all_prior_sizes=pairs,
                   native_cost=str(value), lower=str(Fraction(lower, d)), scale=str(scale),
                   mean=value / scale, all_native_lower=float(Fraction(lower, d * scale)), cpu_s=elapsed,
                   true_inclusion_worst=peak, worst_query=[dates[epoch], pos], exact=lower == d * value,
                   layout=files)
    save_report(folder / "result.json", summary)
    print(case, summary["all_native_lower"], summary["mean"], files["fringe_words"], elapsed, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    a = p.parse_args()
    measure(a.case, a.core)
