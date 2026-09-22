"""Recompute paired summaries from the immutable calendar benchmark record."""
import hashlib
import json
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "measurements-2026-09-22.json"
EXPECTED = "bb6c661522aade9ec5002261391acf528092fefc4632a5cef0cef174b0dcaf18"


def stats(values):
    return {"min": min(values), "median": statistics.median(values), "max": max(values)}


def main():
    raw = SOURCE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED
    data = json.loads(raw)
    runs = data["runs"]
    assert len(runs) == 12
    assert data["metadata"]["source_tree_clean"]
    assert data["metadata"]["source_verified_after_run"]
    result = {
        "raw_sha256": EXPECTED,
        "source_git_head": data["metadata"]["git_head"],
        "runs": len(runs),
        "total_appends_both_archives": sum(2 * r["n"] for r in runs),
        "matched_query_fixtures": sum(q["samples"] for r in runs for q in r["inclusions"] + r["histories"]),
        "timed_proof_generations": sum(q["samples"] * 6 * (2 if q["query"] == "inclusion" else 3) for r in runs for q in r["inclusions"] + r["histories"]),
        "timed_common_verifications": sum(q["samples"] * 4 * 8 for r in runs for q in r["inclusions"] + r["histories"]),
        "timed_historical_checkpoint_calls": sum(r["historical_checkpoints"]["samples"] * 6 * 2 * 8 for r in runs),
        "ratio_direction": "calendar / matched reference; less than one favors calendar",
        "history_reference": "minimum of original and fused per-run generation medians",
        "verification": "Identical proof values and one common frozen verifier; no independent verification improvement.",
        "generation_timing": data["metadata"]["generation_timing"],
        "storage": data["metadata"]["storage"],
        "limitations": data["metadata"]["limitations"],
        "profiles": [],
    }
    for mode in ("flat", "nested", "nested8", "buffered"):
        rows = [r for r in runs if r["mode"] == mode]
        assert len(rows) == 3 and len({r["seed"] for r in rows}) == 3
        assert all(r["frozen_reference_counts_match"] for r in rows)
        profile = {"mode": mode, "n": rows[0]["n"], "ratios": {}, "queries": []}
        for field in ("append_ns_per_record", "payload_bytes", "allocated_bytes", "internal_hashes", "max_append_hashes"):
            profile["ratios"][field] = stats([r["calendar"][field] / r["reference"][field] for r in rows])
        profile["calendar_counts"] = {k: v for k, v in rows[0]["calendar"].items() if k not in ("append_ns_per_record", "setup_ns")}
        profile["setup_ns"] = stats([r["calendar"]["setup_ns"] for r in rows])
        profile["historical_checkpoint_ratio"] = stats([r["historical_checkpoints"]["calendar_ns"] / r["historical_checkpoints"]["reference_ns"] for r in rows])
        for category in ("inclusions", "histories"):
            for i, first in enumerate(rows[0][category]):
                qs = [r[category][i] for r in rows]
                ref = "reference_generation_ns" if category == "inclusions" else "best_reference_generation_ns"
                profile["queries"].append({
                    "query": first["query"], "condition": first.get("mode", first.get("delta")),
                    "generation_ratio": stats([q["calendar_generation_ns"] / q[ref] for q in qs]),
                    "generation_plus_common_verification_ratio": stats([(q["calendar_generation_ns"] + q["common_verification_ns"]) / (q[ref] + q["common_verification_ns"]) for q in qs]),
                    "mean_logical_bytes": stats([q["mean_logical_bytes"] for q in qs]),
                })
        result["profiles"].append(profile)
    medians = [q["generation_ratio"]["median"] for p in result["profiles"] for q in p["queries"]]
    result["generation_cells"] = len(medians)
    result["generation_median_ratio_extent"] = [min(medians), max(medians)]
    result["generation_cells_with_median_above_one"] = sum(x > 1 for x in medians)
    result["efficiency_gate_passed"] = False
    result["gate_reason"] = "Lower retained storage, but append medians are approximately equal and proof generation is slower; no general SOTA result."
    (HERE / "summary-2026-09-22.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "profiles"}, indent=2))
    for p in result["profiles"]:
        print(p["mode"], {k: round(v["median"], 4) for k, v in p["ratios"].items()}, "query_generation", [round(q["generation_ratio"]["median"], 3) for q in p["queries"]])


if __name__ == "__main__":
    main()
