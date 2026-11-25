"""Improve a real historical Patricia cache by exact exchanges without altering its file budget or proof."""

import argparse
import json
import os
from time import process_time

from bench_native_point_cache_gain import FULL, OUT
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES
from native_cache_exchange import improve
from native_exchange_batches import improve_batch
from native_point_cache_gain import Jobs, native_graph
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import MAGIC, _Words, write_cache


def run(case, core, batch=False):
    os.sched_setaffinity(0, {core})
    area = OUT / FULL[case]
    plan = NativePlan(LARGE if case == "go" else OLD / NAMES[case] / "dated")
    edges, roots, weights, ids = native_graph(plan)
    jobs = Jobs(edges, roots, weights=weights, scale_points=True)
    scale = jobs.denominator * jobs.nroots
    for mode, tag in (("discount", "k1-discount"), ("full", "k1-unit")):
        directory = area / f"cut-{tag}-repair8"
        old = _Words(directory / "cache", (MAGIC,), mapped=True, meter=False)
        try:
            require(old.config == [plan.identity, len(plan.hashes)], "different source map cache")
            seed = {v for v, index in enumerate(ids) if old.get(index) is not None}
        finally:
            old.close()
        previous = jobs.cost(seed)
        started = process_time()
        method = improve_batch if batch else improve
        cost, selected, stats = method(jobs, seed)
        seconds = process_time() - started
        dest = area / (f"batched-exchange-{mode}" if batch else f"exchanged-{mode}")
        dest.mkdir(parents=True, exist_ok=True)
        write_cache(plan, dest / "cache", {ids[v] for v in selected}, [], [])
        require((dest / "cache").stat().st_size == (directory / "cache").stat().st_size,
                "exchanging native hashes changed the reconstruction-file tariff")
        new = _Words(dest / "cache", (MAGIC,), mapped=True, meter=False)
        try:
            for v, index in enumerate(ids):
                expected = plan.hashes[index] if v in selected else None
                require(new.get(index) == expected, "wrong physical hash at an old map address")
        finally:
            new.close()
        save_report(dest / "result.json", dict(case=case, mode=mode, addresses=len(edges), quota=len(seed),
                    cost=str(cost), before=str(previous), scale=str(scale), expected=cost / scale,
                    previous_expected=previous / scale, cache_bytes=(dest / "cache").stat().st_size,
                    cpu_s=seconds, **stats))
        print(case, mode, len(seed), len(stats["swaps"]), cost / scale, seconds, flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--core", type=int, required=True)
    p.add_argument("--batch", action="store_true")
    a = p.parse_args()
    run(a.case, a.core, a.batch)
