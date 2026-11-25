"""Compare exact native restoration frontiers at real Go and CT cuts and reverify original responses."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from time import process_time

from bench_vindex_dated_storage import Original, workload
from check_version_page_service import load, verify_service
from check_vindex_dated_storage import AREA as DATED
from lifetime_cache_frontier import cache_certificate, hit_count, minimum_cache, missing_counts, snapshot_cache
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import write_common, write_map
from vindex_external_audit import verify_lookup
from vindex_lifetime_cache import Reader, native_lifetimes, write_cache


AREA = Path("tmp/native-lifetime-minmax-2026-11-25")
RAW = Path("tmp/ordered-catalog-splice-2026-11-25")
NAMES = {"go": "go262144", "go49152": "go49152", "argon": "argon24576", "sabre": "sabre8192"}


def snapshot_bits(periods, dates):
    def present(a, b):
        i = bisect_left(dates, a)
        return i < len(dates) and dates[i] <= b
    return bytearray(present(a, b) for a, b in periods)


def prices(periods, budgets):
    begin = process_time()
    keep = minimum_cache(periods, budgets)
    selected = process_time()
    lower, dates = cache_certificate(periods, budgets)
    certified = process_time()
    snap, anchors = snapshot_cache(periods, budgets)
    optimized = process_time()
    whole = snapshot_bits(periods, anchors)
    for mask in (whole, keep):
        require(all(a <= b for a, b in zip(missing_counts(periods, mask, len(budgets)), budgets, strict=True)),
                "recovery promise fails at an actual date")
    require(sum(keep) == lower == hit_count(periods, dates) - sum(budgets[t] for t in dates)
            and lower <= snap == sum(whole), "native optimality certificate failed")
    return {"digest_words": lower, "certificate_dates": dates, "snap_words": snap, "snapshot_dates": anchors,
            "budget_range": [min(budgets), max(budgets)], "cpu_s": [selected-begin, certified-selected, optimized-certified]}, keep, whole


def available_inputs(plan, raw_path):
    wanted = set(plan.hashes)
    for path in (plan.source / "perfect", raw_path / "raw.perfect"):
        with path.open("rb") as f:
            while chunk := f.read(32 * 8192):
                require(len(chunk) % 32 == 0 and all(chunk[i:i + 32] not in wanted for i in range(0, len(chunk), 32)),
                        "an already available raw/posting digest was charged as a private directory word")
    require(wanted.isdisjoint(plan.other_values), "a common posting root is a directory digest")


def quantiles(values):
    data = sorted(values)
    return dict(mean=sum(data)/len(data), median=median(data), p95=data[(len(data)-1)*95//100], maximum=data[-1])


def check_service(case, folder, name, cache, plan, dates, roots, source, original_rows, raw, posts, periods, kept, *, stock):
    src = plan.source
    reader = Reader(folder, src, cache, mapped=True)
    original = Original(src, True)
    answers = sha256()
    point_hashes, blocks, reads = [], [], []
    try:
        times = sorted(set((0, 1, (plan.epochs + 1)//2, plan.epochs)))
        loads = missing_counts(periods, kept, plan.epochs)
        restorations = []
        for t in times:
            begin = process_time()
            require(reader.restore(t) == roots[t] and reader.hash_calls == (loads[t-1] if t else 0),
                    "physical snapshot disagrees with certified count or old root")
            elapsed = process_time() - begin
            require(all(plan.hashes[i] == h for i, h in reader.memo.items()), "wrong restored original digest")
            restorations.append(dict(epoch=t, end=dates[t-1] if t else 0, native_words=len(reader.memo), hashes=reader.hash_calls,
                                     sha_blocks=reader.sha_blocks, io=reader.reads(), cpu=elapsed))
        for epoch, key in workload(name):
            reader.reset()
            val, wire, ticket = reader.lookup(epoch, key)
            require((val, wire, ticket) == original.lookup(epoch, key), "not byte-identical to native point proof")
            verify_lookup(roots[epoch], key, val, wire)
            answers.update((len(wire)).to_bytes(8, "big") + wire)
            point_hashes.append(reader.hash_calls)
            blocks.append(reader.sha_blocks)
            reads.append(reader.reads()[1])
        signed = verify_service(case, reader, reader, dates, roots, original_rows, raw, posts, source) if stock else None
    finally:
        reader.close()
        original.close()
    return dict(restored=restorations, queries=len(point_hashes), proof_hash=answers.hexdigest(),
                hashes=quantiles(point_hashes), sha_blocks=quantiles(blocks), point_read_bytes=quantiles(reads), signed=signed)


def run(case):
    name = NAMES[case]
    folder = AREA / case
    folder.mkdir(parents=True, exist_ok=True)
    src, dates, original_rows, raw, posts, signed_size, roots = load(case)
    begin = process_time()
    plan = NativePlan(src)
    pins, rows, periods = native_lifetimes(plan)
    require(plan.roots == roots and len(dates) == plan.epochs, "different original calendars")
    raw_path = RAW / case
    available_inputs(plan, raw_path)
    require(set(plan.hashes).isdisjoint(raw.at(t).root for t in dates),
            "a previously available original raw root was charged as a directory word")
    common = write_common(plan, folder / "common")
    routing = write_map(plan, folder / "rank-derived", "rank", leaf_hashes=False, proper_hashes=False)
    shared = {n: (src / n).stat().st_size for n in ("keys", "positions", "perfect")}
    raw_bytes = {n: (raw_path / ("raw." + n)).stat().st_size for n in ("frames", "offsets", "perfect")}
    active = missing_counts(periods, bytearray(len(periods)), len(dates))
    report = dict(case=case, records=dates[-1], signed_size=signed_size, epochs=len(dates), keys=len(plan.key_offsets),
                  directory_versions=len(plan.hashes), pinned_words=len(pins), active_range=[min(active), max(active)],
                  common=common, routing=routing, shared=shared, original_raw_archive=raw_bytes,
                  full_rank_index_bytes=(DATED/name/"rank").stat().st_size + sum(common.values()) + sum(shared.values()),
                  checked_plan_cpu=process_time()-begin, root_calendar=plan.identity.hex(), profiles={})
    profiles = {str(b): [b]*len(dates) for b in (0, 16, 64, 256, 1024)}
    profiles.update(quarter=[n//4 for n in active], half=[n//2 for n in active])
    for label, budgets in profiles.items():
        result, kept, whole = prices(periods, budgets)
        for variant, mask in (("direct", kept), ("snapshots", whole)):
            path = f"{label}-{variant}"
            stats = write_cache(plan, folder / path, pins, rows, mask)
            result[variant] = dict(file=sum(stats.values()), encoding=stats,
                                   index_bytes=sum(shared.values())+sum(common.values())+sum(routing.values())+sum(stats.values()))
            if label == "quarter":
                result[variant]["service"] = check_service(case, folder, name, path, plan, dates, roots, raw_path,
                                                          original_rows, raw, posts, periods, mask, stock=variant=="direct")
        report["profiles"][label] = result
    (folder / "frontier.json").write_text(json.dumps(report, indent=2) + "\n")
    print(case, name, "paid direct/snapshot words",
          [(name, r["digest_words"], r["snap_words"]) for name, r in report["profiles"].items()], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=NAMES)
    run(parser.parse_args().case)
