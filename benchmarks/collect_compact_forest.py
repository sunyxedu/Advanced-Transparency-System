#!/usr/bin/env python3
"""Collect paired public-table measurements and check the scheduling arithmetic."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
import re
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[1]
WIDTHS = [2, 2, 2, 2, 4, 8, 16, 64]
NAMES = ["full", "compact", "full_with_ordinary_cache"]


def schedule(n):
    period, generated, workspace, pending, released = 1, 0, 0, 0, 0
    freezes = []
    for width in WIDTHS:
        count = n // period
        freezes.append(count)
        released += count * width
        if count:
            finished, local = divmod(count - 1, width)
            local += 1
            quota = (width + period - 1) // period
            services = min(width, (n % period + 1) * quota)
            pending += width - services
            generated += finished * width * (width - 1) // 2 + local * (local - 1) // 2
            if local < width:
                generated += min(local, services)
                workspace += local + 1 if services == width else local + 1 + min(local, services)
            elif services < width:
                workspace += width
        period *= width
    return freezes, generated, workspace, pending, released - pending


def percentile(values, fraction):
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def collect(directory):
    processes = []
    for seed in range(3000, 3003):
        raw = (directory / f"compact-forest-{seed}.json").read_bytes()
        data = json.loads(raw)
        assert data["seed"] == seed and data["records"] == 16384
        assert data["widths"] == WIDTHS and data["capacity"] == math.prod(WIDTHS)
        assert data["all_verifications_accepted"] and not data["sota_claim"]
        assert not data["production_setup"]
        assert data["order"] == [(i + seed % 3) % 3 for i in range(3)]
        setups = {s["scheme"]: s for s in data["setup"]}
        runs = {r["scheme"]: r for r in data["runs"]}
        assert [r["scheme"] for r in data["runs"]] == [NAMES[i] for i in data["order"]]
        for name in NAMES:
            compact = name == "compact"
            assert setups[name]["prefix_table_points"] == sum(2*b-1 if compact else b*(b+1)//2 for b in WIDTHS)
            assert setups[name]["ordinary_update_table_points"] == (sum(b*b for b in WIDTHS) if name == NAMES[2] else 0)
            run = runs[name]
            assert len(run["append_with_checkpoint_ns"]) == data["records"]
            assert len(run["queries"]) == 40 and len(run["snapshots"]) == 5
            assert run["all_roots_sha256"] == runs["full"]["all_roots_sha256"]
            assert run["max_columns_per_append"] == 9
            for a, b in zip(run["queries"], runs["full"]["queries"]):
                for key in a:
                    if key not in ("query_ns", "verify_ns"):
                        assert a[key] == b[key]
            for snap, reference in zip(run["snapshots"], runs["full"]["snapshots"]):
                freezes, generated, workspace, pending, serviced = schedule(snap["size"])
                assert snap["prefix_workspace_points"] == (workspace if compact else 0)
                assert snap["prefix_entries_generated"] == (generated if compact else 0)
                assert snap["pending_columns"] == pending
                assert snap["columns_serviced"] == serviced
                assert snap["retained_group_elements"] == reference["retained_group_elements"] + (workspace if compact else 0)
                assert snap["allocated_nodes"] == sum((f+b-1)//b for f,b in zip(freezes,WIDTHS))
            freezes, _, _, pending, serviced = schedule(data["records"])
            assert run["freeze_events"] == freezes
            assert run["pending_columns"] == pending and run["columns_serviced"] == serviced
        timing = (directory / f"compact-forest-{seed}.time").read_text()
        rss = int(re.search(r"(\d+)\s+maximum resident set size", timing)[1])
        processes.append({"output":data,"raw_json_sha256":hashlib.sha256(raw).hexdigest(),
                          "maximum_resident_set_bytes":rss,"time_output":timing})
    summary = []
    query_summary = []
    for name in NAMES:
        runs = [next(r for r in p["output"]["runs"] if r["scheme"] == name) for p in processes]
        setups = [next(r for r in p["output"]["setup"] if r["scheme"] == name) for p in processes]
        summary.append({"scheme":name,
                        "setup_ns_median":statistics.median(s["derivation_ns"] for s in setups),
                        "append_mean_ns_median":statistics.median(statistics.mean(r["append_with_checkpoint_ns"]) for r in runs),
                        "append_p99_ns_median":statistics.median(percentile(r["append_with_checkpoint_ns"],.99) for r in runs),
                        "append_max_ns_median":statistics.median(max(r["append_with_checkpoint_ns"]) for r in runs),
                        "final_state":runs[0]["snapshots"][-1]})
        for i in range(32,40):
            rows = [r["queries"][i] for r in runs]
            query_summary.append({"scheme":name,
                                  **{k:v for k,v in rows[0].items() if k not in ("query_ns","verify_ns","comparison_sha256")},
                                  "query_ns_median":statistics.median(r["query_ns"] for r in rows),
                                  "verify_ns_median":statistics.median(r["verify_ns"] for r in rows)})
    paths = ["Cargo.toml","Cargo.lock","src/hash.rs","src/algebraic.rs","src/algebraic/setup.rs",
             "src/algebraic/prefix.rs","src/algebraic/prefix/deferred.rs","src/algebraic/general_log.rs",
             "src/algebraic/forest.rs","examples/compact_forest.rs","benchmarks/collect_compact_forest.py"]
    command = lambda *args: subprocess.check_output(args,cwd=ROOT,text=True).strip()
    return {"study":"Compact public prefix tables with deferred column preparation","date":"2026-09-10",
            "baseline_commit":"7e3ff00","environment":{"platform":platform.platform(),"rustc":command("rustc","--version"),
            "machine":command("sysctl","-n","hw.model"),"memory_bytes":int(command("sysctl","-n","hw.memsize"))},
            "scope":{"sota_result":False,"key_dictionary_integration":False,"production_setup":False,
                     "timing":"Append includes checkpoint retrieval; queries include historical checkpoint reconstruction; allocation included, output serialization and diagnostic scans excluded. Batched verification includes OS verifier coins.",
                     "parameter_space":"Retained points, not allocator/RSS bytes. Optional ordinary table restores quadratic parameter storage.",
                     "memory":"Whole process: all three parameter variants, one forest, paired roots/proofs, measurement output and allocator retention; not per-variant server RSS.",
                     "setup":"Shared local public-power generation measured separately; each parameter derivation includes legacy-context streaming and optional ordinary precomputation.",
                     "proof_comparison":"Complete Rust Debug representations compared in memory; only SHA-256 fingerprints retained, not an offline cryptographic transcript.",
                     "order":"Three sequential processes; rotate both parameter construction and measurement order by seed modulo three."},
            "fingerprints":{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in paths},
            "validation":{"independent_secret_evaluation_cells":713,"compact_active_commitment_checks":864,
                          "compact_active_opening_checks":3456,"compact_active_suffix_checks":2016,
                          "compact_deferred_commitment_checks":2240,"compact_deferred_opening_checks":3200,
                          "compact_deferred_suffix_checks":5440,"compact_forest_inclusion_comparisons":7736,
                          "compact_forest_consistency_comparisons":8644,"measured_checkpoint_pair_comparisons":98304,
                          "measured_proof_pair_comparisons":240,"measured_verifications":360,
                          "independent_schedule_snapshots":45},
            "summary":summary,"final_query_summary":query_summary,"processes":processes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    artifact = collect(args.directory)
    args.output.write_text(json.dumps(artifact,indent=2)+"\n")
    print(json.dumps({"bytes":args.output.stat().st_size,"sha256":hashlib.sha256(args.output.read_bytes()).hexdigest(),
                      "summary":artifact["summary"],"queries":artifact["final_query_summary"]},indent=2))
