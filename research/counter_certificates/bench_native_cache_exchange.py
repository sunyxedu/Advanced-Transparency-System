"""Find the true best successive exchanges over all original hash addresses at a declared raw quota."""

import argparse
from bisect import bisect_right
import json
import os
from time import process_time

from bench_native_block_price import OUT, all_positions, problem
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from native_cache_exchange import improve
from native_consistency_cache import enumerate_consistency
from packed_digit_runs import require
import raw_native_fringe_store as mixed


def run(case, core):
    os.sched_setaffinity(0, {core})
    dates, _, _, _, _, plan, _, jobs, z, paid, _, _, _, _, scale, _ = problem(case, False, True)
    area = OUT / case / "unrestricted-bounds"
    previous = json.loads((area / "result.json").read_bytes())
    store = mixed.Store(RAW / case, area, dates, plan.roots)
    seed = set()
    try:
        for i in range(len(jobs.child)):
            start, width = plan._first[i], plan.span_size(i)
            if i >= plan.perfect_count:
                if (start, width) in store.offsets:
                    seed.add(i)
            else:
                starts, ends, _ = store.levels[width.bit_length() - 1]
                site = start // width
                j = bisect_right(starts, site) - 1
                if j >= 0 and site < ends[j]:
                    seed.add(i)
    finally:
        store.close()
    require(jobs.cost(paid | seed) == int(previous["native_cost"]) and len(seed) == previous["budget"],
            "independently reopening the old literal words changed the starting point")
    started = process_time()
    cost, selected, stats = improve(jobs, seed, paid)
    elapsed = process_time() - started
    counts, pairs = enumerate_consistency(plan, jobs.denominator, z)
    native, worst, epoch, pos = all_positions(jobs, selected | paid, plan, counts)
    require(cost == native and cost <= int(previous["native_cost"]), "wrong independent whole-history cost")
    folder = area / "exchanged"
    layout = mixed.write(folder, plan, selected)
    save_report(folder / "result.json", dict(case=case, budget=len(seed), native_cost=str(cost), scale=str(scale),
                expected=cost / scale, before=previous["mean"], all_prior_size_pairs=pairs, worst_inclusion=worst,
                worst_query=[dates[epoch], pos], layout=layout, cpu_s=elapsed, **stats))
    print(case, len(stats["swaps"]), cost / scale, stats["visits"], elapsed, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    a = p.parse_args()
    run(a.case, a.core)
