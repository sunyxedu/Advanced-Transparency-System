"""Price and certify arbitrary allocations across disjoint genuine raw and named proof histories."""

import argparse
from bisect import bisect_right
from fractions import Fraction
import gzip
from hashlib import sha256
import json
from math import lcm
import os
from pathlib import Path
from time import process_time

from bench_native_block_price import OUT as RAW, all_positions, problem
from bench_native_point_cache_gain import FULL, OUT as MAP
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES
from native_consistency_cache import enumerate_consistency
from native_exchange_batches import improve_batch
from native_fringe_price_split import split_bound
from native_point_cache_gain import Jobs, native_graph
from native_primary_forest_bound import relax, verify
from packed_digit_runs import require
from raw_native_fringe_store import Store, write
from verify_native_storage_bound import check
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import _Words, MAGIC, write_cache


AREA = Path("tmp/joint-unrestricted-native-history-2026-11-25")


def read_raw(path, plan, source):
    store = Store(source, path, plan.dates, plan.roots)
    try:
        kept = set()
        for i in range(len(plan.values)):
            start, width = plan._first[i], plan.span_size(i)
            if i < plan.perfect_count:
                starts, ends, _ = store.levels[width.bit_length() - 1]
                site = start // width
                k = bisect_right(starts, site) - 1
                if k >= 0 and site < ends[k]:
                    kept.add(i)
            elif (start, width) in store.offsets:
                kept.add(i)
        return kept
    finally:
        store.close()


def read_map(file, plan, ids):
    reader = _Words(file, (MAGIC,), mapped=True, meter=False)
    try:
        require(reader.config == [plan.identity, len(ids)], "different enrolled native key cache")
        return {v for v, i in enumerate(ids) if reader.get(i) is not None}
    finally:
        reader.close()


def witness(path, record):
    blob = gzip.compress(json.dumps(record, separators=(",", ":")).encode(), mtime=0)
    path.write_bytes(blob)
    return sha256(blob).hexdigest()


def run(case, core, phase, rounds):
    from check_vindex_lifetime_cache import RAW as SOURCE
    os.sched_setaffinity(0, {core})
    dates, _, _, _, _, raw, _, rjob, normalizers, pins, _, _, _, _, raw_scale, _ = problem(case, False, True)
    mplan = NativePlan(LARGE if case == "go" else OLD / NAMES[case] / "dated")
    edges, rs, ws, ids = native_graph(mplan)
    mjob = Jobs(edges, rs, weights=ws, scale_points=True)
    require(set(raw.values).isdisjoint(mplan.hashes) and mjob.nroots == len(dates) and rjob.nroots == 2 * len(dates),
            "measured source roles do not have disjoint physical digests or the same schedule")
    folder = AREA / FULL[case]
    folder.mkdir(parents=True, exist_ok=True)
    if phase == "place":
        initial_raw = read_raw(RAW / case / "unrestricted-bounds" / "exchanged", raw, SOURCE / case)
        initial_map = read_map(MAP / FULL[case] / "batched-exchange-discount" / "cache", mplan, ids)
        n = len(rjob.child)
        forest = Jobs([*rjob.child, *[tuple(n + c for c in cs) for cs in mjob.child]], [],
                      weights=rjob.weights + mjob.weights, scale_points=True)
        denominator = lcm(rjob.denominator, mjob.denominator)
        forest.base = [v * (denominator // rjob.denominator) for v in rjob.base]
        forest.base += [v * (denominator // mjob.denominator) for v in mjob.base]
        forest.denominator, forest.nroots = denominator, len(dates)
        scale = denominator * len(dates)
        seed = initial_raw | {n + v for v in initial_map}
        before = forest.cost(pins | seed)
        begin = process_time()
        cost, selected, stats = improve_batch(forest, seed, pins)
        elapsed = process_time() - begin
        x = {v for v in selected if v < n}
        y = {v - n for v in selected if v >= n}
        need, work = forest.factors(selected | pins)
        sold = min(need[i] * work[i] for i in selected)
        bought = max(need[i] * work[i] for i in set(range(len(work))) - selected - pins)
        require(sold >= bought, "a cross-role native exchange remains profitable")
        quote = Fraction(max(1, bought + sold), 2 * scale)
        package = write(folder, raw, x)
        write_cache(mplan, folder / "cache", {ids[i] for i in y}, [], [])
        require(x == read_raw(folder, raw, SOURCE / case) and y == read_map(folder / "cache", mplan, ids),
                "the reopened complete native archive changed a selected word")
        crossed, pairs = enumerate_consistency(raw, rjob.denominator, normalizers)
        original_raw = all_positions(rjob, pins | x, raw, crossed)[0]
        original_map = mjob.cost(y)
        value = 2 * Fraction(original_raw, raw_scale) + Fraction(original_map, mjob.denominator * len(dates))
        require(value == Fraction(cost, scale), "joint native optimization does not equal independently restored roles")
        save_report(folder / "plan.json", dict(case=case, physical=package, quota=len(seed), raw_words=len(x),
                    named_words=len(y), before=str(Fraction(before, scale)), at_most=str(value), expected=float(value),
                    separate_before=float(Fraction(before, scale)), quote=str(quote), map_identity=mplan.identity.hex(),
                    signed_raw=raw.roots[-1].hex(), epochs=len(dates), all_prior_pairs=pairs, passes=stats['passes'],
                    exchanges=len(stats['swaps']), exact_remaining_best=stats['optimal_single_exchange_saving'], cpu_s=elapsed))
        print(case, len(x), len(y), float(value), float(quote), elapsed, flush=True)
        return

    plan = json.loads((folder / "plan.json").read_bytes())
    x = read_raw(folder, raw, SOURCE / case)
    y = read_map(folder / "cache", mplan, ids)
    require(len(x) + len(y) == plan["quota"] and len(x) == plan['raw_words'], "wrong total physical storage")
    upper = 2 * Fraction(rjob.cost(x | pins), raw_scale) + Fraction(mjob.cost(y), mjob.denominator * len(dates))
    require(upper == Fraction(plan['at_most']) and raw.roots[-1].hex() == plan["signed_raw"] and
            mplan.identity.hex() == plan["map_identity"], "wrong normalized workload or enrolled source")
    quote = Fraction(plan["quote"])
    if phase == "certify":
        raw_bill = quote * raw_scale / 2
        b, d, tree = split_bound(rjob, raw.perfect_count, pins, len(x), raw_bill.numerator, raw_bill.denominator,
                                 depth=3, rounds=rounds, feasible_cost=rjob.cost(pins | x), witness=True)
        raw_cert = tree["witness"]
        raw_cert["scaled_lower"] = str(b)
        lower, key_cert = relax(mjob, y, len(y), quote, depth=2, rounds=rounds)
        del key_cert["progression"]
        raw_hash = witness(folder / "raw-bound.gz", raw_cert)
        map_hash = witness(folder / "map-bound.gz", key_cert)
    else:
        previous = json.loads((folder / "bound.json").read_bytes())
        blobs = [(folder / name).read_bytes() for name in ("raw-bound.gz", "map-bound.gz")]
        raw_hash, map_hash = [sha256(v).hexdigest() for v in blobs]
        require([raw_hash, map_hash] == [previous["raw_witness"], previous["map_witness"]],
                "a joint original-word pricing certificate changed")
        raw_cert, key_cert = [json.loads(gzip.decompress(v)) for v in blobs]
    require(quote == 2 * Fraction(int(raw_cert["price"]), int(raw_cert["denominator"]) * raw_scale)
            and raw_cert["budget"] == len(x), "different raw and total quoted prices")
    raw_bound = check(rjob, raw.perfect_count, pins, raw_cert) / raw_scale
    map_bound = verify(mjob, y, len(y), key_cert, depth=2)
    map_quote = Fraction(key_cert["price"], key_cert["denominator"])
    require(0 < map_quote <= quote, "raw and map role prices are not compatible")
    lower = 2 * raw_bound + map_bound - (quote - map_quote) * len(y)
    require(lower <= upper, "a verified feasible shared cache beats the joint lower bound")
    if phase == "certify":
        save_report(folder / "bound.json", dict(case=case, quota=plan["quota"], lower=str(lower), upper=str(upper),
                    lower_expected=float(lower), upper_expected=float(upper), relative_gap=float(upper/lower-1) if lower>0 else None,
                    priced_raw_component=str(raw_bound), priced_map_component=str(map_bound),
                    raw_witness=raw_hash, map_witness=map_hash,quote=str(quote)))
    else:
        require(lower == Fraction(previous["lower"]) and upper == Fraction(previous["upper"]),
                "independent replay did not authenticate the end-to-end storage bounds")
    print(case, phase, plan["quota"], float(lower), float(upper), flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("phase", choices=("place", "certify", "replay"))
    p.add_argument("--core", type=int, required=True)
    p.add_argument("--rounds", type=int, default=64)
    a = p.parse_args()
    run(a.case, a.core, a.phase, a.rounds)
