"""Validate a native all-position storage lower bound against the real archive's feasible hard quota."""

import argparse
from fractions import Fraction
import gzip
from hashlib import sha256
import json
import os
from time import process_time

from bench_native_block_price import OUT, problem
from check_matched_vindex_pages import save_report
from native_fringe_price_split import split_bound
from packed_digit_runs import require


def run(case, core, depth, rounds, gap_step=False, percent=100, witness=False):
    os.sched_setaffinity(0, {core})
    _, _, _, _, _, plan, _, jobs, _, paid, _, _, _, _, scale, _ = problem(case, False, True)
    area = OUT / case
    old = json.loads((area / "hard-quota-guard-0" / "certificate.json").read_bytes())
    base = json.loads((area / "unrestricted-bounds" / "result.json").read_bytes())
    swap = area / "unrestricted-bounds" / "exchanged" / "result.json"
    cost = int(json.loads(swap.read_bytes())["native_cost"] if swap.exists() else base["native_cost"])
    start = process_time()
    value, denominator, stats = split_bound(jobs, plan.perfect_count, paid, old["quota"],
                                           old["search"]["price_num"] * percent, old["search"]["price_den"] * 100,
                                           depth=depth, rounds=rounds, feasible_cost=cost if gap_step else None, witness=witness)
    require(Fraction(value, denominator) <= cost, "dual prices exceeded a real archive")
    if percent == 100:
        require(Fraction(base["lower"]) <= Fraction(value, denominator), "the price search lost its initial bound")
    report = dict(case=case, depth=depth, rounds=len(stats["trajectory"]), copies=stats["clones"],
                  original_variables=stats["distinct_originals"], quota=old["quota"], scale=str(scale),
                  lower=str(Fraction(value, denominator)), upper=str(cost),
                  lower_expected=float(Fraction(value, denominator * scale)), upper_expected=cost / scale,
                  known_relative_gap=float(Fraction(cost * denominator - value, value)),
                  cpu_s=process_time() - start,
                  progression=[[float(Fraction(lb, denominator * scale)), active] for lb, active in stats["trajectory"]])
    suffix = f"-gap-{percent}" if gap_step or percent != 100 else ""
    name=f"price-split-{depth}-{rounds}{suffix}"
    if witness:
        cert=stats["witness"]
        cert.update(case=case,scaled_lower=str(value),scale=str(scale),last_raw_root=plan.roots[-1].hex())
        blob=gzip.compress(json.dumps(cert,separators=(",",":")).encode(),mtime=0)
        file=area/"unrestricted-bounds"/(name+".gz")
        file.write_bytes(blob)
        report.update(witness=file.name,witness_sha256=sha256(blob).hexdigest(),witness_bytes=len(blob))
    save_report(area / "unrestricted-bounds" / (name+".json"), report)
    print(case, depth, rounds, report["lower_expected"], report["upper_expected"], report["cpu_s"], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    p.add_argument("--depth", type=int, default=4)
    p.add_argument("--rounds", type=int, default=32)
    p.add_argument("--gap-step",action="store_true")
    p.add_argument("--percent",type=int,default=100)
    p.add_argument("--witness",action="store_true")
    a = p.parse_args()
    run(a.case, a.core, a.depth, a.rounds, a.gap_step, a.percent, a.witness)
