"""Isolated digest-event allocation/work screens, without execution timings."""

import argparse
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--reuse-evidence", type=Path,
                        help="reuse verified native results when only the orchestration/check matrix changed")
    args = parser.parse_args()
    previous = json.loads(args.reuse_evidence.read_text()) if args.reuse_evidence else None
    if previous:
        assert previous["passed"] and previous["kind"] == "digest-event-requested-allocation-and-construction-work-screen"
        for source, fingerprint in previous["sources_sha256"].items():
            # The native binary and fixture code must stay identical. The
            # orchestrator may add accounting cases without rerunning old ones.
            if repo / source != Path(__file__).resolve():
                assert sha(repo / source) == fingerprint, source
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    raw = repo / "tmp/counter-certificate-2026-10-02/capacity-screen"
    raw.mkdir(parents=True, exist_ok=True)
    reuse_snapshot = raw / "reuse-source-evidence.json"
    if previous:
        reuse_snapshot.write_bytes(args.reuse_evidence.read_bytes())
    manifest = here / "native/Cargo.toml"
    build_command = [str(binary / "cargo"), "build", "--release", "--offline", "--manifest-path", str(manifest),
                     "--target-dir", str(target), "--example", "capacity_screen"]
    result = subprocess.run(build_command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (raw / "build.log").write_text(result.stdout)
    if result.returncode:
        print(result.stdout, end="")
        raise SystemExit(result.returncode)
    assert "warning:" not in result.stdout, result.stdout
    executable = target / "release/examples/capacity_screen"
    if previous:
        assert previous["executable_sha256"] == sha(executable)
    cached = {(record["phase"], record["result"]["backend"], record["result"]["pattern"], record["result"]["mapped_events"]): record
              for record in previous["records"]} if previous else {}
    backends = ["counter16", "persistent"]
    patterns = ["fresh", "hot", "mixed4096"]
    validation_lengths = [0, 1, 2, 8, 9, 37, 65, 73]
    screen_lengths = [4099, 65539]
    records = []
    for phase, lengths in [("accounting-validation", validation_lengths), ("construction-screen", screen_lengths)]:
        for length, pattern, backend in product(lengths, patterns, backends):
            command = [str(executable), backend, pattern, str(length)]
            prefix = raw / f"{phase}-{backend}-{pattern}-{length}"
            stdout, stderr = prefix.with_suffix(".json"), prefix.with_suffix(".stderr")
            prior = cached.get((phase, backend, pattern, length))
            if prior:
                assert prior["command"] == command
                assert str(stdout.relative_to(repo)) == prior["stdout"] and sha(stdout) == prior["stdout_sha256"]
                assert str(stderr.relative_to(repo)) == prior["stderr"] and sha(stderr) == prior["stderr_sha256"]
                row = json.loads(stdout.read_text())
                assert row == prior["result"] and not stderr.read_text()
            else:
                result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                stdout.write_text(result.stdout)
                stderr.write_text(result.stderr)
                assert result.returncode == 0, (command, result.returncode, result.stderr)
                assert not result.stderr, (command, result.stderr)
                row = json.loads(result.stdout)
            assert row["capacity_matches_allocator"] and row["drop_restores_live_bytes"]
            assert row["requested_live_bytes"] == sum(row["capacity_components"].values())
            assert row["construction_peak_requested_bytes"] >= row["requested_live_bytes"]
            expected_distinct = length if pattern == "fresh" else min(length, 1 if pattern == "hot" else 4096)
            assert row["distinct_keys"] == expected_distinct
            if backend == "persistent":
                assert row["index_hash_calls"] == 6 + 8 * length + expected_distinct + row["copied_map_branches"] - length.bit_count()
            else:
                assert row["index_hash_calls"] <= 156 * length + 3
            records.append({"phase": phase, "command": command, "result": row, "reused_identical_native_result": prior is not None,
                            "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                            "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)})
            if phase == "construction-screen":
                print(json.dumps({"backend": backend, "pattern": pattern, "mapped_events": length,
                                  "requested_live_bytes": row["requested_live_bytes"],
                                  "index_hash_calls": row["index_hash_calls"]}), flush=True)
    assert any(record["phase"] == "accounting-validation" and record["result"]["pending_jobs"] > 0 for record in records)
    sources = sorted([Path(__file__).resolve(), here / "native/Cargo.toml", here / "native/Cargo.lock",
                      *here.joinpath("native/src").rglob("*.rs"), *here.joinpath("native/examples").rglob("*.rs")])
    dependency = repo / "research/grouped_catalog/native"
    sources += sorted([dependency / "Cargo.toml", dependency / "Cargo.lock", *dependency.joinpath("src").rglob("*.rs")])
    evidence = {"kind": "digest-event-requested-allocation-and-construction-work-screen", "passed": True,
                "event_bytes": 64, "key_bits": 256, "hash_bits": 256, "native_reference_bits": 64,
                "counter_bucket_factor": 16, "counter_base_height": 2,
                "scope": "same mapped Event streams, retained original checkpoints/key histories and chronology; one backend per process; every append publishes its index checkpoint",
                "accounting": "System allocator wrapper counts live requested layout bytes and construction peak; exact equality with independently reported capacities; after correctness queries/drop live bytes return to initial state",
                "fixtures": "one-at-a-time deterministic SHA-256 key/record digests and interval seed fixtures; fixture hash calls are separate from index hashes, with no randomness theorem inferred",
                "queries": "post-capture source-scan history/latest checks at empty, half and final original prefixes; proof allocations are excluded from construction memory",
                "not_validated": ["density-two native implementation", "full raw-source/certificate/auditor comparison", "uniform seed sampling", "execution latency or throughput", "serialized proof sizes", "RSS, malloc overhead, stack or realloc internal transient memory", "cryptographic security", "general input distribution", "SOTA improvement or novelty"],
                "build_command": build_command, "build_log": str((raw / "build.log").relative_to(repo)),
                "build_log_sha256": sha(raw / "build.log"), "executable_sha256": sha(executable),
                "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "validation_processes": len(validation_lengths) * len(patterns) * len(backends),
                "screen_processes": len(screen_lengths) * len(patterns) * len(backends),
                "new_processes_this_run": sum(not record["reused_identical_native_result"] for record in records),
                "reused_evidence_snapshot": str(reuse_snapshot.relative_to(repo)) if previous else None,
                "reused_evidence_snapshot_sha256": sha(reuse_snapshot) if previous else None,
                "records": records,
                "sources_sha256": {str(p.relative_to(repo)): sha(p) for p in sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "validation_processes": evidence["validation_processes"],
                      "screen_processes": evidence["screen_processes"]}), flush=True)


if __name__ == "__main__":
    main()
