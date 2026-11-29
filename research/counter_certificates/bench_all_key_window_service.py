"""Measure complete native proofs under fixed placements on source-derived unseen requests."""

import argparse
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory

from bench_all_key_window_archive import AREA, ARCHIVES, TRACE, law_sample, profiles
from bench_combined_native_archive import HERE as NATIVE_BENCH
from bench_native_point_cache_gain import FULL
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES
from external_prefix_caps import encode
from native_point_cache_gain import Jobs, native_graph
from native_window_workload import questions, replay
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from vindex_dated_plan import NativePlan


def sampled_panel(dates, posts, families, seeds):
    # Freeze sample sizes and seeds independently of any measured placement.
    rng = Random(seeds["panel"])
    regular = law_sample(dates, posts, families, seeds["population"])
    mixed = questions(dates, posts, seeds["stress"])
    strata = [("population", task) for task in rng.sample(regular, min(768, len(regular)))]
    if posts:
        # The stress generator appends one full history for a frequent name.
        strata.extend(("stress", task) for task in rng.sample(mixed[:-1], min(127, len(mixed)-1)))
        strata.append(("frequent full history", mixed[-1]))
    else:
        strata.extend(("stress", task) for task in rng.sample(mixed, min(128, len(mixed))))
    rng.shuffle(strata)
    return [task for _, task in strata], dict(Counter(label for label, _ in strata))


def source_answers(panel, dates, roots, posts, rows):
    encoded = []
    for kind, e, *args in panel:
        if kind != "name":
            encoded.append([kind, e+1, *args])
            continue
        key, lo, hi, latest = args
        occurrences = posts.get(key, ())
        start = bisect_left(occurrences, lo)
        end = bisect_left(occurrences, hi)
        if latest:
            start = max(start, end-1)
        hits = [[p, sha256(rows[p]).digest()] for p in occurrences[start:end]]
        expected = sha256(encode([hits])).digest()
        encoded.append(["named", [0, e+1, dates[e], roots[e], [args]], expected])
    return encoded


def run(case, core, rounds, postings=False, byte_ceiling=False, second_panel=False,
        matched_grain=False, tuned_grain=False, regular_exceptions=False, routed_exceptions=False,
        reduced_exceptions=False):
    require(rounds > 0, "specify a positive number of trials")
    os.sched_setaffinity(0, {core})
    _, dates, rows, raw, posts, signed_size, pin = load(case)
    plan = RawPlan(rows, dates)
    require(plan.roots == [raw.at(n).root for n in dates], "source chronology disagrees")
    mplan = NativePlan(LARGE if case == "go" else OLD / NAMES[case] / "dated")
    edges, roots, _, ids = native_graph(mplan)
    families = profiles(dates, posts, Jobs(edges, roots, scale_points=True), roots)
    seeds=(dict(population=279613,stress=901771,panel=325073,order=462221) if second_panel else
           dict(population=416503,stress=542993,panel=854267,order=181031))
    panel, strata = sampled_panel(dates, posts, families, seeds)
    name = FULL[case]
    source = ARCHIVES/name
    location = AREA/name
    folders = {"full-budget greedy":source/"cut-greedy-causal", "separate-law joint":source/"cut-joint-exchanged",
               "finite-trace":TRACE/name/"cut-learned", "all registered names":location/"cut-all-keys"}
    reference = folders["separate-law joint"]
    report = location/"paired-service.json"
    if postings:
        from bench_selectable_posting_archive import OUT
        selected = OUT/name
        folders = {"full-budget greedy":folders["full-budget greedy"], "all registered names":folders["all registered names"],
                   "greedy using selected-file reader":selected/"cut-original-greedy",
                   "population using selected-file reader":selected/"cut-original-population",
                   "selectable reduced":selected/"reduced"/"cut-all-addresses",
                   "selectable large":selected/"large"/"cut-all-addresses",
                   "selectable guarded":selected/"guarded"/"cut-all-addresses"}
        report=selected/"paired-guarded.json"
    if byte_ceiling:
        from bench_selectable_posting_archive import OUT
        selected=OUT/name
        folders={"full-budget greedy":source/"cut-greedy-causal", "population fixed grain":location/"cut-all-keys",
                 "greedy using selected-file reader":selected/"cut-original-greedy",
                 "full byte ceiling":selected/"bytes"/"cut-all-addresses"}
        report=selected/"paired-byte-current.json"
    if matched_grain:
        from bench_selectable_posting_archive import OUT
        selected = OUT/name
        folders = {
            "matched fixed grain": selected/"matched-fixed"/"cut-fixed-grain",
            "full byte ceiling": selected/"bytes"/"cut-all-addresses",
        }
        report = selected/"paired-matched-grain.json"
    if tuned_grain:
        from bench_selectable_posting_archive import OUT
        selected = OUT/name
        tuned = json.loads((selected/"matched-fixed/tuned-grains/all-refined-best.json").read_bytes())
        folders = {
            "tuned regular grain": Path(tuned["archive"]),
            "full byte ceiling": selected/"bytes"/"cut-all-addresses",
        }
        report = selected/"paired-all-refined-grains.json"
    if regular_exceptions or routed_exceptions or reduced_exceptions:
        from bench_selectable_posting_archive import OUT
        selected = OUT/name
        tuned = json.loads((selected/"matched-fixed/tuned-grains/all-refined-best.json").read_bytes())
        optional = selected/"regular-exceptions"
        report_file = optional/"verified-best.json"
        if reduced_exceptions:
            selection = "half-gain.json" if reduced_exceptions == "half-gain" else "verified.json"
            report_file = optional/"space-tradeoff"/selection
        hybrid = json.loads(report_file.read_bytes())
        folders = {
            "stock regular grain": Path(tuned["archive"]),
            "regular with empty exception kernel": Path(tuned["archive"]),
            "regular with exceptions": Path(hybrid["archive"]),
        }
        report = selected/("paired-routed-exceptions.json" if routed_exceptions else "paired-regular-exceptions.json")
        if reduced_exceptions:
            routed_exceptions = True
            report = selected/("paired-half-gain.json" if reduced_exceptions == "half-gain" else "paired-space-tradeoff.json")
    if second_panel:
        report=report.with_stem(report.stem+"-panel2")
    gold = replay(reference, panel, dates, pin, rows, raw, plan, mplan, ids, posts, capture=True)
    tasks = source_answers(panel, dates, plan.roots, posts, rows)
    trials = {k: [] for k in folders}
    orders = []
    rng = Random(seeds["order"])
    def fresh(tmp, *args):
        proc = subprocess.run([sys.executable, NATIVE_BENCH, *args], cwd=tmp, capture_output=True)
        require(proc.returncode == 0, proc.stderr.decode()[-1200:])
        return json.loads(proc.stdout)

    with TemporaryDirectory() as tmp:
        query = Path(tmp)/"requests"
        query.write_bytes(encode([tasks, pin, dates, plan.roots]))
        routing = Path(tmp)/"active-slots"
        if routed_exceptions:
            from bench_backward_radix_store import Native
            with Native(folders["regular with exceptions"]) as db:
                backend = getattr(db.common,"post_backend",None)
                routing.write_bytes(encode(sorted(backend.exception_slots()) if backend else []))
        source_name = "go" if case.startswith("go") else case
        _, trust, _, wasm, driver, notes = config("go" if source_name == "go" else "sabre")
        registry = Path(tmp)/"registered"
        registry.write_bytes(encode([source_name, trust.policy, *[str(p.resolve()) for p in (wasm, driver, notes)]]))
        authority = fresh(tmp, "authority", reference.resolve(), query, registry)
        require(authority == signed_size, "the independently verified upstream source size differs")
        for _ in range(rounds):
            order = list(folders)
            rng.shuffle(order)
            orders.append(order)
            for label in order:
                kernel, options = "cold", []
                if label == "regular with empty exception kernel":
                    kernel = "cold-regular-kernel"
                    if routed_exceptions:
                        kernel, options = "cold-routed-regular", [routing]
                elif routed_exceptions and label == "regular with exceptions":
                    kernel = "cold-routed-exceptions"
                row = fresh(tmp, kernel, folders[label].resolve(), query, *options)
                require(row["evidence_sha256"] == gold["output"] and row["proof_bytes"] == gold["inventory"]["output_bytes"],
                        "the timed original producer emitted different proof or record bytes")
                trials[label].append(row)

    sizes = {k:sum(p.stat().st_size for p in folder.rglob("*") if p.is_file()) for k, folder in folders.items()}
    medians = {k:{role:median(t["cpu_s"][role] for t in vs) for role in ("named", "position", "consistency")}
               for k, vs in trials.items()}
    for k, vs in trials.items():
        medians[k]["total"] = median(t["total_cpu"] for t in vs)
        medians[k]["startup"] = median(t["startup_cpu_s"] for t in vs)
        medians[k]["peak_rss_kib"] = median(t["peak_rss_kib"] for t in vs)
    save_report(report, dict(case=case, source_signed_size=signed_size, core=core, rounds=rounds,
        strata=strata, requests=len(panel), inventory=gold["inventory"], proof_sha256=gold["output"],
        physical_bytes=sizes, median_cpu_s=medians, order=orders, trials=trials,
        sampling_seeds=seeds))
    print(case, len(panel), [(k, sizes[k], round(medians[k]["total"], 4)) for k in folders], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=FULL)
    parser.add_argument("--core", type=int, required=True)
    parser.add_argument("--rounds", type=int, default=5)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--postings", action="store_true")
    modes.add_argument("--byte-ceiling", action="store_true")
    modes.add_argument("--matched-grain", action="store_true",
                       help="compare the fixed-grain and selectable archives at the same byte ceiling")
    modes.add_argument("--tuned-grain", action="store_true",
                       help="compare the best fitted regular grain to selectable addresses")
    modes.add_argument("--regular-exceptions", action="store_true",
                       help="compare exceptions to a tuned regular archive through stock and identical readers")
    modes.add_argument("--routed-exceptions", action="store_true",
                       help="use the stock reader for names with no exceptional posting subtree")
    modes.add_argument("--reduced-exceptions", nargs="?", const="smallest", choices=("smallest","half-gain"),
                       help="time a space-reduced archive through the same two regular controls")
    parser.add_argument("--second-panel", action="store_true")
    args = parser.parse_args()
    run(args.case, args.core, args.rounds, args.postings, args.byte_ceiling, args.second_panel,
        matched_grain=args.matched_grain, tuned_grain=args.tuned_grain,
        regular_exceptions=args.regular_exceptions, routed_exceptions=args.routed_exceptions,
        reduced_exceptions=args.reduced_exceptions)
