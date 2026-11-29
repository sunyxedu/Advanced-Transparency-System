"""Compare exact old-window compilers on the same issued inputs and all persistent output addresses."""

import argparse
from bisect import bisect_left
from hashlib import sha256
from math import lcm
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time
import tracemalloc

from all_key_raw_windows import compile_rates as reference
from bench_native_point_cache_gain import FULL
from check_matched_vindex_pages import save_report
from check_version_page_service import load
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from window_profile_sweep import compile_rates as sweep


OUT = Path("tmp/issued-window-compiler-2026-11-29")


def sources(case):
    if case.startswith("dense"):
        n = int(case.removeprefix("dense"))
        require(n > 0, "positive dense size required")
        rows = [p.to_bytes(8, "big") for p in range(n)]
        posts = {}
        for p in range(n):
            for key in (p, n + p % 13):
                posts.setdefault(key, []).append(p)
        dates = list(range(1, n + 1))
        return RawPlan(rows, dates), posts
    _, dates, rows, raw, posts, _, _ = load(case)
    plan = RawPlan(rows, dates)
    require(plan.roots == [raw.at(n).root for n in dates], "different original issued chronology")
    return plan, posts


def schedules(plan, posts, dense, arbitrary):
    births = sorted(v[0] for v in posts.values())
    sizes = [bisect_left(births, n) for n in plan.dates]
    scale = 1 if dense else lcm(*(x for x in sizes if x))
    family = [[], [], [], []]
    rng = Random(438701)
    for e, (n, size) in enumerate(zip(plan.dates, sizes, strict=True)):
        if not size:
            continue
        rate = 1 if dense else scale // size
        for idx, (lo, hi) in enumerate(((0,n), (n//3,n-n//7), (0,n), (n//5,n-n//6))):
            if arbitrary:
                lo, hi = sorted(rng.choices(range(n+1), k=2))
            family[idx].append((e,lo,hi,rate))
    return family


def run(case, core, rounds, memory, arbitrary, monotone):
    os.sched_setaffinity(0, {core})
    plan, posts = sources(case)
    families = schedules(plan, posts, case.startswith("dense"), arbitrary)
    full, latest = families[0] + families[1], families[2] + families[3]
    methods = {"range tree":lambda:reference(plan, posts, full, latest),
               "endpoint sweeps":lambda:sweep(plan, posts, full, latest)}
    if monotone:
        from window_profile_sweep_monotone import compile_monotone_rates
        def ordered():
            operands = [0] * len(plan.values)
            rows = [0] * plan.n
            nonempty = joins = 0
            for idx, family in enumerate(families):
                rates, stats = compile_monotone_rates(plan, posts, family, latest=idx>=2)
                for v, x in enumerate(rates):
                    operands[v] += x
                for p, x in enumerate(stats["returned"]):
                    rows[p] += x
                nonempty += stats["nonempty"]
                joins += stats["fixed_outer"]
            return operands, dict(returned=rows, nonempty=nonempty, fixed_outer=joins)
        methods["monotone endpoints"] = ordered
    rng = Random(54833)
    trials = {k:[] for k in methods}
    peaks = {}
    gold = None
    for _ in range(rounds):
        order = list(methods)
        rng.shuffle(order)
        for label in order:
            t = process_time()
            rates, stats = methods[label]()
            trials[label].append(process_time()-t)
            output = (rates, stats["returned"], stats["nonempty"], stats["fixed_outer"])
            if gold is None:
                gold = output
            require(output == gold, "compiler disagrees on an original operand, returned row or outer join")
    if memory:
        for label, method in methods.items():
            tracemalloc.start()
            result = method()
            _, peaks[label] = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            del result
    identity = sha256()
    for values in (gold[0], gold[1], gold[2:]):
        for weight in values:
            data = weight.to_bytes(max(1,(weight.bit_length()+7)//8), "big")
            identity.update(len(data).to_bytes(4, "big"))
            identity.update(data)
    suffix = ("-arbitrary" if arbitrary else "-monotone") + ("-three" if monotone else "")
    out = OUT/(FULL.get(case, case) + suffix + ".json")
    report = dict(case=case, raw_rows=plan.n, issued=len(plan.dates), names=len(posts),
                  occurrences=sum(map(len, posts.values())), holds=len(full)+len(latest), addresses=len(gold[0]),
                  max_output_exposure_bits=max(map(int.bit_length, gold[0]), default=0),
                  rate_sha256=identity.hexdigest(), rounds=rounds, core=core,
                  additional_traced_peak_bytes=peaks, median_cpu_s={k:median(v) for k,v in trials.items()}, trials=trials)
    save_report(out, report)
    print(case, report["median_cpu_s"], peaks, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", required=True, type=int)
    p.add_argument("--rounds", type=int, default=5)
    p.add_argument("--memory", action="store_true")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--arbitrary", action="store_true")
    g.add_argument("--monotone", action="store_true")
    args = p.parse_args()
    run(args.case, args.core, args.rounds, args.memory, args.arbitrary, args.monotone)
