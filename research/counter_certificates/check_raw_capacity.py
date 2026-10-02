"""Matched raw producer/auditor allocation and work; no timing or SOTA claim."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def total_bytes(value):
    return sum(map(total_bytes, value.values())) if isinstance(value, dict) else value


def expected_source(count, pattern):
    raw_bytes = outputs = events = 0
    keys = set()
    for i in range(count):
        if pattern == "fresh":
            labels = [i]
        elif pattern == "hot":
            labels = [0]
        elif pattern == "mixed4096":
            labels = [i % 4096]
        else:
            labels = [] if i % 8 == 0 else [0] * 8 if i % 8 == 1 else [0, 1 + i % 4096, 1 + i % 4096]
        keys.update(labels)
        raw_bytes += 18 + 8 * len(labels)
        outputs += len(labels)
        events += 1 + len(set(labels))
    return raw_bytes, outputs, events, len(keys) + int(count > 0)


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    native = here / "native"
    correctness = json.loads((native / "test-evidence.json").read_text())
    assert correctness["exit_code"] == 0
    for name, digest in correctness["sources_sha256"].items():
        assert sha(native / name) == digest, name
    for name, digest in correctness["local_dependency_sources_sha256"].items():
        assert sha(repo / name) == digest, name
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    raw = repo / "tmp/counter-certificate-2026-10-02/matched-raw-capacity"
    raw.mkdir(parents=True, exist_ok=True)
    build = [str(binary / "cargo"), "build", "--release", "--offline", "--manifest-path", str(native / "Cargo.toml"),
             "--target-dir", str(target), "--example", "raw_capacity_screen"]
    result = subprocess.run(build, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (raw / "build.log").write_text(result.stdout)
    assert result.returncode == 0 and "warning:" not in result.stdout, result.stdout
    executable = target / "release/examples/raw_capacity_screen"
    backends = ["persistent", "compact3k2", "compact4k2", "compact3k4", "compact16k2"]
    patterns = ["fresh", "hot", "mixed4096", "fanout"]
    validation_lengths = [0, 1, 2, 4, 9, 17, 33, 37, 65, 73, 145]
    screen_lengths = [4099, 65539]
    records = []
    common_fields = ["raw_records", "mapped_events", "raw_bytes", "mapper_output_labels", "label_bytes",
                     "source_leaf_hash_bytes_per_participant", "label_hash_bytes_per_participant", "event_hash_bytes_per_participant",
                     "source_parent_hashes_per_participant", "source_root_fold_hashes_per_participant", "max_source_folds_per_record", "source_root"]
    for phase, lengths in [("accounting-validation", validation_lengths), ("construction-screen", screen_lengths)]:
        for count in lengths:
            for pattern in patterns:
                expected_bytes, outputs, events, distinct = expected_source(count, pattern)
                reference = None
                for backend in backends:
                    command = [str(executable), backend, pattern, str(count)]
                    prefix = raw / f"{phase}-{backend}-{pattern}-{count}"
                    stdout, stderr = prefix.with_suffix(".json"), prefix.with_suffix(".stderr")
                    result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    stdout.write_text(result.stdout)
                    stderr.write_text(result.stderr)
                    assert result.returncode == 0 and not result.stderr, (command, result.returncode, result.stderr)
                    row = json.loads(result.stdout)
                    assert row["capacity_matches_allocator"] and row["drop_restores_live_bytes"]
                    assert row["retained_certificates"] == 0 and row["query_checks"] == 9
                    assert row["requested_live_bytes"] == total_bytes(row["capacity_components"])
                    assert row["producer_capacity_bytes"] == total_bytes(row["capacity_components"]["producer"])
                    assert row["auditor_capacity_bytes"] == total_bytes(row["capacity_components"]["auditor"])
                    assert row["construction_peak_requested_bytes"] >= row["requested_live_bytes"]
                    assert (row["raw_bytes"], row["mapper_output_labels"], row["mapped_events"]) == (expected_bytes, outputs, events)
                    assert row["label_bytes"] == 8 * outputs
                    assert row["source_leaf_hash_bytes_per_participant"] == 2 * (expected_bytes + count)
                    assert row["source_parent_hashes_per_participant"] == count - count.bit_count()
                    assert row["source_root_fold_hashes_per_participant"] == sum(i.bit_count() - 1 for i in range(1, count + 1))
                    assert row["fixture_seed_hash_calls"] == 5 * row["seed_requests"]
                    if backend == "persistent":
                        assert row["baseline_distinct_keys"] == distinct
                        assert row["append_index_hashes_per_participant"] == 8 * events + distinct + row["copied_map_branches_per_participant"] - events.bit_count()
                        assert row["transcript_checkpoint_rehashes"] == events - count
                        assert row["seed_requests"] == row["compact_service_steps_per_participant"] == 0
                    else:
                        assert row["baseline_distinct_keys"] is None
                        assert row["transcript_checkpoint_rehashes"] == row["copied_map_branches_per_participant"] == 0
                    if reference is None:
                        reference = row
                    else:
                        for field in common_fields:
                            assert row[field] == reference[field], (backend, pattern, count, field)
                        for field in ["source_tree", "raw_boundaries", "event_metadata", "record_descriptors", "raw_payloads"]:
                            assert row["capacity_components"]["producer"][field] == reference["capacity_components"]["producer"][field]
                    records.append({"phase": phase, "command": command, "result": row,
                                    "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                                    "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)})
                    if phase == "construction-screen":
                        print(json.dumps({"backend": backend, "pattern": pattern, "raw_records": count,
                                          "live_bytes": row["requested_live_bytes"], "peak_bytes": row["construction_peak_requested_bytes"],
                                          "append_index_hashes_each": row["append_index_hashes_per_participant"]}), flush=True)
        print(json.dumps({"phase": phase, "processes": len(lengths) * len(patterns) * len(backends), "passed": True}), flush=True)
    for backend in backends[1:]:
        assert any(r["phase"] == "accounting-validation" and r["result"]["backend"] == backend
                   and r["result"]["pending_jobs_per_participant"] > 0 for r in records), backend
    sources = sorted([Path(__file__).resolve(), native / "Cargo.toml", native / "Cargo.lock", native / "test-evidence.json",
                      native / "examples/raw_capacity_screen.rs", *native.joinpath("src").glob("*.rs")])
    dependency = repo / "research/grouped_catalog/native"
    sources += sorted([dependency / "Cargo.toml", dependency / "Cargo.lock", *dependency.joinpath("src").rglob("*.rs")])
    evidence = {"kind": "matched-raw-producer-and-auditor-requested-capacity-screen", "passed": True,
                "scope": "one complete raw producer and one own-state semantic audit replica per isolated process; all original data-state checkpoints retained; mapper/source/event/query representations and actual raw records shared across backends",
                "profiles": backends, "compact_base_height": 2, "compact_block_bits": 256, "key_bits": 256, "digest_bits": 256, "native_reference_bits": 64,
                "accounting": "forwarding System allocator counts requested live heap and construction pipeline peak; exact agreement with separately reported component capacities; full drop restores the initial live count",
                "work": "source/mapping/index hashes and input bytes, actual persistent branch copies, compact service steps, release transcript scans/wrapper rehashes and five SHA fixture hashes per seed; backend-specific operations are not interchangeable time units",
                "certificate_scope": "zero certificates retained in measured data state; complete native certification is correctness-checked separately; E retained certificates at q=3 add at least 9680*E signature bytes plus checkpoint/identifier/framing storage; key/policy/library workspace is additional",
                "query_checks": "after construction capture, history/latest/suffix/extension checks at empty, half and final raw prefixes for two fixture keys and one absent key; raw outputs checked against source fixture generation",
                "randomness": "reproducible public SHA-derived interval seeds, not uniform independent sampling or a query-distribution experiment",
                "validation_processes": len(validation_lengths) * len(patterns) * len(backends),
                "screen_processes": len(screen_lengths) * len(patterns) * len(backends),
                "not_validated": ["complete certificate archive capacity", "multiple independent OS process resident footprints", "RSS, allocator metadata, stack or realloc internal transients", "uniform seed sampling", "execution time or throughput", "serialized proof sizes", "production security or CT parsing", "novelty or SOTA improvement"],
                "build_command": build, "build_log": str((raw / "build.log").relative_to(repo)), "build_log_sha256": sha(raw / "build.log"),
                "executable_sha256": sha(executable), "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "records": records, "sources_sha256": {str(p.relative_to(repo)): sha(p) for p in sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "processes": len(records), "evidence": str(args.evidence)}), flush=True)


if __name__ == "__main__":
    main()
