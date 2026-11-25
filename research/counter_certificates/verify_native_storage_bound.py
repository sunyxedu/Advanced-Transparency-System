"""Verify portable nonnegative native price shares without replaying their search or trusting its decisions."""

import argparse
from collections import defaultdict
from copy import copy
from fractions import Fraction
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path

from bench_native_block_price import problem
from native_block_price import priced
from native_point_cache_gain import Jobs
from packed_digit_runs import require


def check(jobs, first, prepaid, cert):
    paid = set(prepaid)
    price, multiplier = int(cert["price"]), int(cert["denominator"])
    depth, budget = cert["depth"], cert["budget"]
    require(price > 0 and multiplier > 0 and 0 <= depth and isinstance(budget, int) and budget >= 0,
            "invalid certificate price, size or depth")
    share, expenses = {}, defaultdict(int)
    for r, v, value in cert["shares"]:
        q = int(value)
        require(0 <= v < first <= r < len(jobs.child) and
                v not in paid and r not in paid and q > 0 and (r, v) not in share,
                "invalid priced occurrence")
        share[r, v] = q
        expenses[v] += q
    require(all(q <= price for q in expenses.values()), "an original saved word was charged above its quoted price")
    fringe = set(range(first, len(jobs.child))) - paid
    # The two independent programs below use one ordinary ancestor-state DP on genuine
    # complete addresses and a second on all expanded dated trees. Neither uses the search bins.
    aligned = copy(jobs)
    aligned.base = [rate * multiplier for rate in jobs.base]
    prices = [price - expenses.get(v, 0) for v in range(len(jobs.child))]
    work, kept, _ = priced(aligned, 0, compact=False, prepaid=paid | fringe, tariffs=prices)
    objective = work + sum(prices[v] for v in kept)

    children, direct, weights, tariffs = [], [], [], []
    used = set()

    def insert(kids, seed, weight, fee):
        kids = [k for k in kids if k is not None]
        if len(kids) == 1:
            kids.append(insert([], 0, 0, 0))
        v = len(children)
        children.append(tuple(kids))
        direct.append(seed)
        weights.append(weight)
        tariffs.append(fee)
        return v

    def subtree(r, v, levels):
        if not levels or v in paid:
            return None
        if (r, v) in share:
            used.add((r, v))
        kids = [subtree(r, c, levels - 1) for c in jobs.child[v]]
        return insert(kids, 0, jobs.weights[v], share.get((r, v), 0))

    translated = {}
    for r in sorted(fringe):
        kids = [subtree(r, child, depth) if child < first else translated.get(child) for child in jobs.child[r]]
        translated[r] = insert(kids, jobs.base[r] * multiplier, jobs.weights[r], price)
    require(used == set(share), "a share lies outside the permitted genuine truncated subtree")
    forest = Jobs(children, [], weights=weights, scale_points=True)
    forest.base = direct
    require(all(len(parents) <= 1 for parents in forest.parents), "a purported local occurrence was shared")
    parents = [p[0] if p else -1 for p in forest.parents]
    roots = [i for i, p in enumerate(parents) if p < 0]
    p = direct.copy()
    for v in reversed(range(len(children))):
        if parents[v] >= 0:
            p[v] += p[parents[v]]
    compiled = [True] * len(p), parents, roots, p, 0
    child_work, saved, _ = priced(forest, 0, compact=False, compiled=compiled, tariffs=tariffs)
    bound = objective + child_work + sum(tariffs[v] for v in saved) - price * budget
    require(bound == int(cert["scaled_lower"]), "the claimed all-native lower bound differs under exact forest replay")
    return Fraction(bound, multiplier)


def run(path, core):
    os.sched_setaffinity(0, {core})
    file = Path(path)
    link = json.loads(file.with_suffix(".json").read_bytes())
    blob = file.read_bytes()
    require(link["witness_sha256"] == sha256(blob).hexdigest(), "mismatched saved price certificate")
    cert = json.loads(gzip.decompress(blob))
    _, _, _, _, _, plan, _, jobs, _, paid, _, _, _, _, scale, _ = problem(cert["case"], False, True)
    require(str(scale) == cert["scale"] and cert["last_raw_root"] == plan.roots[-1].hex()
            and cert["budget"] == link["quota"], "incorrect source or workload for this certificate")
    lower = check(jobs, plan.perfect_count, paid, cert)
    require(lower == Fraction(link["lower"]), "reported expected work is not the certified lower bound")
    print(cert["case"], cert["budget"], float(lower / scale), len(cert["shares"]), "exact shares verified", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("certificate")
    p.add_argument("--core", type=int, required=True)
    a = p.parse_args()
    run(a.certificate, a.core)
