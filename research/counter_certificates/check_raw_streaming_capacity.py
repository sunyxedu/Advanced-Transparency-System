"""Current-only Persistent replay capacity; pinned full-state comparator, no timing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

from check_raw_capacity import expected_source
from check_raw_queries import source_oracle


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def segmented_bytes(count, item_bytes):
    if not count:
        return 0
    blocks = count.bit_length()
    descriptor_capacity = 1 << (blocks - 1).bit_length()
    return ((1 << blocks) - 1) * item_bytes + descriptor_capacity * 24


def frontier_bytes(levels, item_bytes):
    return 0 if not levels else max(4, 1 << (levels - 1).bit_length()) * item_bytes


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    native = here / "native"
    correctness_path = native / "test-evidence.json"
    correctness = json.loads(correctness_path.read_text())
    assert correctness["exit_code"] == 0
    for name, digest in correctness["sources_sha256"].items():
        assert sha(native / name) == digest, name
    for name, digest in correctness["local_dependency_sources_sha256"].items():
        assert sha(repo / name) == digest, name
    assert sha(repo / correctness["raw_log"]) == correctness["raw_sha256"]
    pinned = "40ad4c4"
    capacity_path = here / "raw-capacity-evidence.json"
    old = json.loads(capacity_path.read_text())
    assert old["passed"]
    assert subprocess.check_output(["git", "show", f"{pinned}:{capacity_path.relative_to(repo)}"], cwd=repo) == capacity_path.read_bytes()
    for path, digest in old["sources_sha256"].items():
        blob = subprocess.check_output(["git", "show", f"{pinned}:{path}"], cwd=repo)
        assert hashlib.sha256(blob).hexdigest() == digest, path
    references = {(r["result"]["pattern"], r["result"]["raw_records"]): r["result"]
                  for r in old["records"] if r["result"]["backend"] == "persistent"}
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    raw_dir = repo / "tmp/counter-certificate-2026-10-02/streaming-persistent-capacity"
    raw_dir.mkdir(parents=True, exist_ok=True)
    build = [str(binary / "cargo"), "build", "--release", "--offline", "--manifest-path", str(native / "Cargo.toml"),
             "--target-dir", str(target), "--example", "raw_streaming_capacity_screen"]
    result = subprocess.run(build, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (raw_dir / "build.log").write_text(result.stdout)
    assert result.returncode == 0 and "warning:" not in result.stdout, result.stdout
    executable = target / "release/examples/raw_streaming_capacity_screen"
    patterns = ["fresh", "hot", "mixed4096", "fanout"]
    lengths = [0, 1, 2, 37, 145, 4099, 65539]
    matched = ["mapped_events", "raw_bytes", "mapper_output_labels", "label_bytes", "source_leaf_hash_bytes_per_participant",
               "label_hash_bytes_per_participant", "event_hash_bytes_per_participant", "source_parent_hashes_per_participant",
               "source_root_fold_hashes_per_participant", "append_index_hashes_per_participant", "total_hash_calls_per_participant",
               "map_branch_reads_per_participant", "transcript_checkpoint_rehashes", "transcript_height_visits", "seed_requests",
               "baseline_distinct_keys", "source_root", "index_root", "producer_capacity_bytes"]
    records = []
    for count in lengths:
        for pattern in patterns:
            command = [str(executable), "persistent", pattern, str(count)]
            prefix = raw_dir / f"{pattern}-{count}"
            stdout, stderr = prefix.with_suffix(".json"), prefix.with_suffix(".stderr")
            result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout.write_text(result.stdout)
            stderr.write_text(result.stderr)
            assert result.returncode == 0 and not result.stderr, (command, result.returncode, result.stderr)
            row = json.loads(result.stdout)
            assert (row["backend"], row["pattern"], row["raw_records"]) == ("persistent", pattern, count)
            assert row["capacity_matches_allocator"] and row["each_drop_matches_capacity"] and row["drop_restores_live_bytes"]
            assert row["retained_certificates"] == row["seed_requests"] == 0
            expected_bytes, outputs, events, distinct = expected_source(count, pattern)
            assert (row["raw_bytes"], row["mapper_output_labels"], row["mapped_events"], row["baseline_distinct_keys"]) == (expected_bytes, outputs, events, distinct)
            assert (row["stream_new_leaves"], row["stream_new_branches"]) == (distinct, max(0, distinct - 1))
            assert row["stream_map_items_inserted"] == distinct + max(0, distinct - 1)
            assert row["stream_map_block_allocations"] == distinct.bit_length() + max(0, distinct - 1).bit_length()
            assert row["source_leaf_hash_bytes_per_participant"] == 2 * (expected_bytes + count)
            assert row["source_parent_hashes_per_participant"] == count - count.bit_count()
            assert row["source_root_fold_hashes_per_participant"] == sum(i.bit_count() - 1 for i in range(1, count + 1))
            assert row["stream_source_levels_visited"] == sum(i.bit_length() for i in range(1, count + 1))
            assert row["append_index_hashes_per_participant"] == 8 * events + distinct + row["rehashed_map_branches_per_participant"] - events.bit_count()
            components, frontiers = row["stream_capacity_components"], row["stream_frontiers"]
            assert components["current_leaves"] == segmented_bytes(distinct, 144)
            assert components["current_branches"] == segmented_bytes(max(0, distinct - 1), 56)
            assert components["chronology_frontier"] == frontier_bytes(events.bit_length(), 65)
            assert components["source_frontier"] == frontier_bytes(count.bit_length(), 33)
            assert frontiers == {"chronology_levels": events.bit_length(), "chronology_peaks": events.bit_count(),
                                 "source_levels": count.bit_length(), "source_peaks": count.bit_count()}
            assert row["stream_auditor_capacity_bytes"] == sum(components.values())
            assert row["requested_live_bytes"] == sum(row[k] for k in ["producer_capacity_bytes", "full_auditor_capacity_bytes", "stream_auditor_capacity_bytes"])
            assert row["combined_construction_peak_requested_bytes"] >= row["requested_live_bytes"]
            _, roots = source_oracle(count, pattern)
            assert (events, bytes(row["source_root"]).hex()) == roots[count]
            reference = references[pattern, count]
            for field in matched:
                assert row[field] == reference[field], (pattern, count, field)
            assert row["full_auditor_capacity_bytes"] == reference["auditor_capacity_bytes"]
            assert row["rehashed_map_branches_per_participant"] == reference["copied_map_branches_per_participant"]
            records.append({"command": command, "result": row, "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                            "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)})
            if count in [4099, 65539]:
                print(json.dumps({"pattern": pattern, "raw_records": count, "distinct_keys": distinct,
                                  "full_auditor_bytes": row["full_auditor_capacity_bytes"], "stream_auditor_bytes": row["stream_auditor_capacity_bytes"]}), flush=True)
    sources = sorted([Path(__file__).resolve(), here / "check_raw_capacity.py", here / "check_raw_queries.py", correctness_path,
                      native / "Cargo.toml", native / "Cargo.lock", native / "examples/raw_streaming_capacity_screen.rs",
                      native / "examples/support/raw_query_fixture.rs", *native.joinpath("src").glob("*.rs")])
    dependency = repo / "research/grouped_catalog/native"
    sources += sorted([dependency / "Cargo.toml", dependency / "Cargo.lock", *dependency.joinpath("src").rglob("*.rs")])
    evidence = {"kind": "current-only-persistent-raw-auditor-requested-capacity", "passed": True,
                "scope": "one complete Persistent producer, one complete own-state audit replica and one current-only own-state auditor per isolated process; exact shared raw source, mapper and checkpoint bytes",
                "theory": "D current leaves and max(0,D-1) current branches; O(log L + log N) frontier entries; append hash count identical to historical path-copying construction",
                "accounting": "forwarding System allocator; retained sum agrees with component capacities; dropping each participant separately independently verifies its reported requested bytes; final drop returns to initial live count",
                "peak_scope": "combined three-participant construction plus shared raw input/transcript temporary allocations; NOT the peak of an isolated streaming auditor",
                "work": "identical raw/mapping/source/index hash work, producer branch copies versus auditor branch rehashes, current-node inserts, map path capacity and frontier visits/growth; no equation of unlike counters with time",
                "certificate_scope": "zero retained certificates or signing-policy/key objects; E historical q=3 Persistent certificates still add 10034*E wire bytes, with policy, in-memory and signature-library storage additional",
                "native_layout": {"key_bits": 256, "digest_bits": 256, "reference_bits": 64, "current_leaf_bytes": 144,
                                  "branch_bytes": 56, "chronology_peak_option_bytes": 65, "source_peak_option_bytes": 33},
                "not_validated": ["streaming Compact auditor", "novelty or SOTA", "execution time or throughput", "RSS, allocator metadata or stack", "isolated streaming pipeline peak", "realloc-internal transients", "durable auditor restart"],
                "pinned_capacity_commit": subprocess.check_output(["git", "rev-parse", pinned], cwd=repo, text=True).strip(),
                "pinned_capacity_evidence": str(capacity_path.relative_to(repo)), "pinned_capacity_evidence_sha256": sha(capacity_path),
                "pinned_capacity_matches": len(records), "processes": len(records), "lengths": lengths, "patterns": patterns,
                "build_command": build, "build_log": str((raw_dir / "build.log").relative_to(repo)), "build_log_sha256": sha(raw_dir / "build.log"),
                "executable_sha256": sha(executable), "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "records": records, "sources_sha256": {str(p.relative_to(repo)): sha(p) for p in sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "processes": len(records), "evidence": str(args.evidence)}), flush=True)


if __name__ == "__main__":
    main()
