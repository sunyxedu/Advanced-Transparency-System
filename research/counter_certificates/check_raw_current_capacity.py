"""Matched current-only Persistent/Compact raw audit capacity; no timing claim."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from check_raw_capacity import expected_source
from check_raw_queries import source_oracle
from check_raw_streaming_capacity import frontier_bytes, segmented_bytes


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pinned_evidence(repo, path, commit):
    assert subprocess.check_output(["git", "show", f"{commit}:{path.relative_to(repo)}"], cwd=repo) == path.read_bytes()
    evidence = json.loads(path.read_text())
    assert evidence["passed"]
    for name, digest in evidence["sources_sha256"].items():
        blob = subprocess.check_output(["git", "show", f"{commit}:{name}"], cwd=repo)
        assert hashlib.sha256(blob).hexdigest() == digest, name
    for record in evidence["records"]:
        for output in ["stdout", "stderr"]:
            assert sha(repo / record[output]) == record[f"{output}_sha256"]
    return evidence


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    native = here / "native"
    correctness_path = native / "test-evidence.json"
    correctness = json.loads(correctness_path.read_text())
    assert correctness["exit_code"] == 0 and correctness["test_runs"][0]["passed"] >= 123
    for name, digest in correctness["sources_sha256"].items():
        assert sha(native / name) == digest, name
    for name, digest in correctness["local_dependency_sources_sha256"].items():
        assert sha(repo / name) == digest, name
    assert sha(repo / correctness["raw_log"]) == correctness["raw_sha256"]
    capacity_path = here / "raw-capacity-evidence.json"
    prior_current_path = here / "raw-streaming-capacity-evidence.json"
    capacity = pinned_evidence(repo, capacity_path, "40ad4c4")
    prior_current = pinned_evidence(repo, prior_current_path, "1ebb540")
    references = {(r["result"]["backend"], r["result"]["pattern"], r["result"]["raw_records"]): r["result"] for r in capacity["records"]}
    prior_references = {(r["result"]["pattern"], r["result"]["raw_records"]): r["result"] for r in prior_current["records"]}
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    raw_dir = repo / "tmp/counter-certificate-2026-10-02/matched-current-capacity"
    raw_dir.mkdir(parents=True, exist_ok=True)
    build = [str(binary / "cargo"), "build", "--release", "--offline", "--manifest-path", str(native / "Cargo.toml"),
             "--target-dir", str(target), "--example", "raw_current_capacity_screen"]
    result = subprocess.run(build, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (raw_dir / "build.log").write_text(result.stdout)
    assert result.returncode == 0 and "warning:" not in result.stdout, result.stdout
    executable = target / "release/examples/raw_current_capacity_screen"
    patterns = ["fresh", "hot", "mixed4096", "fanout"]
    lengths = [0, 1, 2, 37, 145, 4099, 65539]
    backends = ["persistent", "compact3k2", "compact4k2", "compact3k4", "compact16k2"]
    matched = ["mapped_events", "raw_bytes", "mapper_output_labels", "label_bytes", "source_leaf_hash_bytes_per_participant",
               "label_hash_bytes_per_participant", "event_hash_bytes_per_participant", "source_parent_hashes_per_participant",
               "source_root_fold_hashes_per_participant", "transcript_checkpoint_rehashes", "transcript_height_visits", "seed_requests",
               "fixture_seed_hash_calls", "source_root", "index_root", "producer_capacity_bytes"]
    renamed = {"full_append_index_hashes": "append_index_hashes_per_participant", "full_total_hash_calls": "total_hash_calls_per_participant",
               "full_compact_service_steps": "compact_service_steps_per_participant", "full_compact_height_visits": "compact_height_visits_per_participant",
               "full_copied_branches": "copied_map_branches_per_participant", "full_map_branch_reads": "map_branch_reads_per_participant",
               "full_auditor_capacity_bytes": "auditor_capacity_bytes"}
    records = []
    for count in lengths:
        for pattern in patterns:
            expected_bytes, outputs, events, distinct = expected_source(count, pattern)
            _, roots = source_oracle(count, pattern)
            for backend in backends:
                command = [str(executable), backend, pattern, str(count)]
                prefix = raw_dir / f"{backend}-{pattern}-{count}"
                stdout, stderr = prefix.with_suffix(".json"), prefix.with_suffix(".stderr")
                result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stdout.write_text(result.stdout)
                stderr.write_text(result.stderr)
                assert result.returncode == 0 and not result.stderr, (command, result.returncode, result.stderr)
                row = json.loads(result.stdout)
                assert (row["backend"], row["pattern"], row["raw_records"]) == (backend, pattern, count)
                assert row["capacity_matches_allocator"] and row["each_drop_matches_capacity"] and row["drop_restores_live_bytes"]
                assert row["retained_certificates"] == 0
                assert (row["raw_bytes"], row["mapper_output_labels"], row["mapped_events"]) == (expected_bytes, outputs, events)
                assert row["source_leaf_hash_bytes_per_participant"] == 2 * (expected_bytes + count)
                assert row["source_parent_hashes_per_participant"] == count - count.bit_count()
                assert row["source_root_fold_hashes_per_participant"] == sum(i.bit_count() - 1 for i in range(1, count + 1))
                assert row["current_source_levels_visited"] == sum(i.bit_length() for i in range(1, count + 1))
                common_hashes = 9 + 2 * count + outputs + events + row["source_parent_hashes_per_participant"] + row["source_root_fold_hashes_per_participant"]
                for participant in ["full", "current"]:
                    assert row[f"{participant}_total_hash_calls"] == common_hashes + row[f"{participant}_append_index_hashes"]
                components, state = row["current_memory"]["components"], row["current_memory"]["counts"]
                assert components["source_frontier"] == frontier_bytes(count.bit_length(), 33)
                assert (state["source_levels"], state["source_peaks"]) == (count.bit_length(), count.bit_count())
                assert row["current_auditor_capacity_bytes"] == sum(components.values())
                assert row["requested_live_bytes"] == sum(row[k] for k in ["producer_capacity_bytes", "full_auditor_capacity_bytes", "current_auditor_capacity_bytes"])
                assert row["combined_construction_peak_requested_bytes"] >= row["requested_live_bytes"]
                assert row["current_seed_reads"] == row["seed_requests"]
                assert row["fixture_seed_hash_calls"] == 5 * row["seed_requests"]
                assert row["current_compact_service_steps"] <= min(row["current_compact_service_bound"], row["full_compact_service_steps"])
                assert (events, bytes(row["source_root"]).hex()) == roots[count]
                reference = references[backend, pattern, count]
                for field in matched:
                    assert row[field] == reference[field], (backend, pattern, count, field)
                for field, old_field in renamed.items():
                    assert row[field] == reference[old_field], (backend, pattern, count, field)
                if backend == "persistent":
                    old = prior_references[pattern, count]
                    assert row["current_auditor_capacity_bytes"] == old["stream_auditor_capacity_bytes"]
                    assert row["current_total_hash_calls"] == old["total_hash_calls_per_participant"]
                    assert row["current_append_index_hashes"] == 8 * events + distinct + row["current_rehashed_branches"] - events.bit_count()
                    assert row["full_copied_branches"] == row["current_rehashed_branches"]
                    assert row["current_new_map_nodes"] == distinct + max(0, distinct - 1)
                    assert row["maximum_current_map_path_capacity"] == old["stream_maximum_path_capacity"]
                    assert components == old["stream_capacity_components"]
                    assert components["current_leaves"] == segmented_bytes(distinct, 144)
                    assert components["current_branches"] == segmented_bytes(max(0, distinct - 1), 56)
                    assert components["chronology_frontier"] == frontier_bytes(events.bit_length(), 65)
                    assert state == dict(old["stream_frontiers"], leaf_nodes=distinct, branch_nodes=max(0, distinct - 1))
                    assert row["current_run_allocations"] == row["current_pending_boundaries"] == row["seed_requests"] == 0
                else:
                    assert row["current_run_allocations"] == events
                    assert row["current_new_map_nodes"] == row["current_rehashed_branches"] == 0
                    assert state["heights"] == events.bit_length()
                    assert state["pending_jobs"] <= row["maximum_current_pending_jobs"] <= state["heights"]
                    assert state["queued_runs"] <= 4 * state["heights"]
                    assert state["recent_roots"] <= 4 * state["heights"]
                    assert state["live_entries"] <= state["entry_capacity"] <= 14 * sum(min(distinct, 1 << h) for h in range(state["heights"]))
                records.append({"command": command, "result": row, "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                                "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)})
                if count in [4099, 65539]:
                    print(json.dumps({"backend": backend, "pattern": pattern, "raw_records": count, "distinct_keys": distinct,
                                      "producer_bytes": row["producer_capacity_bytes"], "current_auditor_bytes": row["current_auditor_capacity_bytes"],
                                      "current_hash_calls": row["current_total_hash_calls"]}), flush=True)
        print(json.dumps({"raw_records": count, "processes_complete": len(records)}), flush=True)
    for backend in backends[1:]:
        rows = [r["result"] for r in records if r["result"]["backend"] == backend]
        assert any(r["current_memory"]["counts"]["pending_jobs"] > 0 for r in rows), backend
        assert any(r["current_memory"]["counts"]["pending_jobs"] == 0 for r in rows), backend
        assert any(r["current_append_index_hashes"] != r["full_append_index_hashes"] for r in rows), backend
    sources = sorted([Path(__file__).resolve(), here / "check_raw_capacity.py", here / "check_raw_queries.py", here / "check_raw_streaming_capacity.py",
                      correctness_path, native / "Cargo.toml", native / "Cargo.lock", native / "examples/raw_current_capacity_screen.rs",
                      native / "examples/support/raw_query_fixture.rs", *native.joinpath("src").glob("*.rs")])
    dependency = repo / "research/grouped_catalog/native"
    sources += sorted([dependency / "Cargo.toml", dependency / "Cargo.lock", *dependency.joinpath("src").rglob("*.rs")])
    evidence = {"kind": "matched-current-only-raw-auditor-requested-capacity", "passed": True,
                "scope": "one complete producer, one complete own-state replica and one current-only own-state replica per isolated process; exact same raw bytes, mapper, source roots, event checkpoints and release seeds",
                "theory": {"persistent_current_state": "O(D*(kappa+lambda+w)+(lambda+w)*(log L+log N)) bits",
                           "compact_current_state": "O(D*(1+log(L/D))*(kappa+lambda+w)+(lambda+w)*(log^2 L+log N)) bits for 1<=D<=L and fixed supported profile",
                           "compact_service": "O(log L) model steps per mapped event for fixed base height; raw mapping/input, seed generation and allocation latency separate",
                           "comparison": "no asymptotic current-auditor space advantage; full historical producer storage/query tradeoff must remain in comparison"},
                "accounting": "forwarding System allocator; retained capacities equal total live requested bytes; each separate drop independently confirms participant capacity; final drop restores initial allocation",
                "peak_scope": "combined producer/full-replica/current-replica plus shared raw input/transcript construction workspace; not isolated current-auditor peak",
                "work": "full and current Compact index hashes and service charged separately due different partial-job progress/root caching; all raw mapping and both source hash passes shared; fixture seed hashing and transcript work separate; counters are not elapsed time",
                "certificate_scope": "zero certificates/keys/policy in measured data state; E original q=3 wire certificates add 10034*E bytes for Persistent or 10040*E for Compact; in-memory objects and policy/key state additional",
                "system_formula": "producer_capacity_bytes + A*current_auditor_capacity_bytes is the sum of measured requested retained data bytes for A independent replicas; add E certificate encodings separately; no claim about OS resident footprint",
                "randomness": "same deterministic SHA-derived interval seeds as frozen screens; not uniform independent sampling or a probability experiment",
                "not_validated": ["novelty or SOTA", "execution time or throughput", "RSS, allocator metadata or stack", "isolated streaming pipeline peak", "realloc-internal transients", "durable auditor restart", "coalesced publication epoch comparison", "production cryptographic parameters"],
                "pinned_full_capacity_commit": subprocess.check_output(["git", "rev-parse", "40ad4c4"], cwd=repo, text=True).strip(),
                "pinned_full_capacity_evidence": str(capacity_path.relative_to(repo)), "pinned_full_capacity_sha256": sha(capacity_path),
                "pinned_persistent_current_commit": subprocess.check_output(["git", "rev-parse", "1ebb540"], cwd=repo, text=True).strip(),
                "pinned_persistent_current_evidence": str(prior_current_path.relative_to(repo)), "pinned_persistent_current_sha256": sha(prior_current_path),
                "pinned_full_matches": len(records), "pinned_persistent_current_matches": len(prior_references),
                "processes": len(records), "lengths": lengths, "patterns": patterns, "profiles": backends,
                "build_command": build, "build_log": str((raw_dir / "build.log").relative_to(repo)), "build_log_sha256": sha(raw_dir / "build.log"),
                "executable_sha256": sha(executable), "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "records": records, "sources_sha256": {str(p.relative_to(repo)): sha(p) for p in sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "processes": len(records), "evidence": str(args.evidence)}), flush=True)


if __name__ == "__main__":
    main()
