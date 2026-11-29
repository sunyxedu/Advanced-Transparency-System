"""Fit and certify a joint native archive on complete name-window, raw inclusion and consistency requests."""

import argparse
import json
import os
from pathlib import Path
from time import process_time

from bench_combined_native_archive import OUT as ARCHIVES, link
from bench_native_block_price import problem
from bench_native_point_cache_gain import FULL
from check_matched_vindex_pages import save_report
from check_version_page_service import load
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES, RAW
from joint_native_history_exchange import AREA as JOINT, read_raw, read_map
from native_exchange_batches import improve_batch
from native_point_cache_gain import Jobs, native_graph
from native_window_workload import posting_weights, questions, replay
from packed_digit_runs import require
from raw_native_fringe_store import write
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import write_cache


AREA = Path("tmp/complete-native-window-workload-2026-11-25")


def run(case, core):
    os.sched_setaffinity(0, {core})
    name = FULL[case]
    _, _, _, _, posts, _, old_maps = load(case)
    dates, rows, raw, authority_size, _, plan, _, rjob, _, pins, _, _, _, causal, _, _ = problem(case, False, True)
    mplan = NativePlan(LARGE if case == "go" else OLD / NAMES[case] / "dated")
    edges, _, _, ids = native_graph(mplan)
    folder = AREA / name
    service = ARCHIVES / name
    original = service / "cut-joint-exchanged"
    require(original.is_dir(), "the signed-source original service needs to be enrolled first")
    current = JOINT / name
    x = read_raw(current, plan, RAW / case)
    y = read_map(current / "cache", mplan, ids)
    nraw = len(rjob.child)
    old = x | {nraw + v for v in y}
    budget = len(old)
    trained = folder / "cut-learned"
    trained.mkdir(parents=True, exist_ok=True)
    for f in original.iterdir():
        if f.is_file() and f.name not in ("cache", "raw-runs", "raw-suffix"):
            link(f, trained / f.name)
    plans = {"previous-joint": (original, old)}
    rank = service / "cut-greedy-causal"
    ranked_map = read_map(rank / "cache", mplan, ids)
    plans["full-budget-greedy"] = rank, causal | {nraw + v for v in ranked_map}
    results = {}
    for part, seed in (("training", 217341), ("holdout", 542993)):
        qs = questions(dates, posts, seed)
        source = replay(original, qs, dates, old_maps, rows, raw, plan, mplan, ids, posts, capture=True)
        weights = [1] * nraw + posting_weights(mplan, ids, source["grain"])
        graph = Jobs([*rjob.child, *[tuple(nraw + c for c in cs) for cs in edges]], [],
                     weights=weights, scale_points=True)
        graph.base = source["raw_base"] + source["map_base"]
        graph.nroots = len(qs)
        if part == "training":
            begin = process_time()
            value, selected, trace = improve_batch(graph, old, pins)
            elapsed = process_time() - begin
            a = {v for v in selected if v < nraw}
            b = {v - nraw for v in selected if v >= nraw}
            write(trained, plan, a)
            write_cache(mplan, trained / "cache", {ids[v] for v in b}, [], [])
            require(a == read_raw(trained, plan, RAW / case) and b == read_map(trained / "cache", mplan, ids),
                    "physical full-window cache differs from the optimized original words")
            plans["complete-window"] = trained, selected
            save_report(folder / "placement.json", dict(case=case, original_signed_size=authority_size, budget=budget,
                        retained_raw=len(a), retained_map=len(b), training_variable_hashes=value,
                        exchanges=len(trace["swaps"]), passes=trace["passes"], selection_cpu_s=elapsed,
                        lower_exchange_price=trace["optimal_single_exchange_saving"]))
        scores = {}
        for label, (files, words) in plans.items():
            predicted = source["fixed"] + graph.cost(pins | words)
            actual = replay(files, qs, dates, old_maps, rows, raw, plan, mplan, ids, posts, capture=False)
            require(actual["output"] == source["output"] and actual["inventory"] == source["inventory"],
                    "different complete old responses under the alternative native archive")
            require(predicted == actual["actual"], f"{label}: predicted {predicted}, actual {actual['actual']}")
            scores[label] = dict(total=predicted, per_request=predicted / len(qs), words=len(words),
                                 bytes=sum(f.stat().st_size for f in files.rglob("*") if f.is_file()))
        results[part] = dict(queries=len(qs), inventory=source["inventory"], encoded_sha256=source["output"],
                             constant_hashes=source["fixed"], native=scores)
        save_report(folder / "results.json", results)
        print(case, part, source['fixed'], [(name, v['total']) for name, v in scores.items()], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    a = p.parse_args()
    run(a.case, a.core)
