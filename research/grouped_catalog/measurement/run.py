"""Measure matched event-index layouts after the native theory/correctness gates."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summary(samples):
    ordered = sorted(samples)
    return {"samples": len(samples), "mean_ns": statistics.mean(samples),
            "median_ns": statistics.median(samples),
            "p95_ns": ordered[(95 * len(ordered) - 1) // 100],
            "p99_ns": ordered[(99 * len(ordered) - 1) // 100], "max_ns": ordered[-1]}


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[2]
    native = here.parent / "native"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", type=int, nargs="+", default=[4099, 65539])
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    if min(args.sizes) < 16 or args.trials < 1:
        parser.error("positive trials and sizes >= 16 are required")
    available = sorted(os.sched_getaffinity(0))
    cpu = available[0] if args.cpu is None else args.cpu
    if cpu not in available:
        parser.error("requested CPU is unavailable")
    taskset = shutil.which("taskset")
    if not taskset:
        parser.error("taskset is required for recorded CPU pinning")
    toolchain = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    environment = os.environ.copy()
    environment.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"),
                       RUSTC=str(toolchain / "rustc"), RUSTDOC=str(toolchain / "rustdoc"))
    directory = repo / "tmp/grouped-catalog-measurement-2026-10-01"
    directory.mkdir(exist_ok=True, parents=True)
    raw_dir = directory / "raw"
    raw_dir.mkdir(exist_ok=True)
    build_command = [str(toolchain / "cargo"), "build", "--release", "--offline", "--locked",
                     "--manifest-path", str(here / "Cargo.toml"), "--target-dir", str(directory / "target")]
    build_evidence = []
    binaries = {}
    for kind, features in [("memory", ["--features", "allocation-counter"]), ("timing", [])]:
        command = build_command + features
        build = subprocess.run(command, env=environment, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log = directory / f"build-{kind}.log"
        log.write_text(build.stdout)
        if build.returncode:
            raise RuntimeError(build.stdout)
        binary = directory / f"measure-{kind}"
        shutil.copy2(directory / "target/release/ats-grouped-measurement", binary)
        binaries[kind] = binary
        build_evidence.append({"command": command, "binary": str(binary.relative_to(repo)),
                               "binary_sha256": digest(binary), "log": str(log.relative_to(repo)),
                               "log_sha256": digest(log)})
    profiles = ["full", "fast", "linear2"]
    patterns = ["fresh", "hot", "mixed"]
    cases = {}
    common_transcripts = {}
    process_runs = []

    def run(kind, trial, n, pattern, profile):
        stem = f"{kind}-{trial}-{n}-{pattern}-{profile}"
        path = raw_dir / f"{stem}.json"
        command = [taskset, "-c", str(cpu), str(binaries[kind]), profile, pattern, str(n)]
        with path.open("w") as output:
            result = subprocess.run(command, stdout=output, stderr=subprocess.PIPE, text=True)
        if result.returncode:
            raise RuntimeError(f"{stem}: {result.stderr}")
        data = json.loads(path.read_text())
        assert data["allocation_counter"] == (kind == "memory")
        key = (n, pattern, profile)
        case = cases.setdefault(key, {"n": n, "pattern": pattern, "profile": profile, "trials": []})
        signatures = [(q["t"], q["seed"], q["absent"], q["checkpoint"], q["proof_sha256"], q["output_records"])
                      for q in data["queries"]]
        previous = common_transcripts.setdefault((n, pattern), signatures)
        assert signatures == previous, f"mismatched original-root proof: {stem}"
        if kind == "memory":
            assert data["heap_report"] == data["heap_measured"]
            case.update({"heap_bytes": data["heap_report"], "append_peak_bytes": data["append_peak"],
                         "pending_jobs": data["pending_jobs"], "total_body_steps": data["total_steps"],
                         "max_body_steps": data["max_steps"]})
        else:
            assert data["heap_report"] == case["heap_bytes"]
            assert data["total_steps"] == case["total_body_steps"]
            queries = []
            for query in data["queries"]:
                entry = {k: v for k, v in query.items() if k not in ("generate_ns", "verify_ns")}
                entry.update(generate=summary(query["generate_ns"]), verify=summary(query["verify_ns"]))
                queries.append(entry)
            case["trials"].append({"trial": trial, "append_with_checkpoint": summary(data["append_ns"]),
                                   "queries": queries})
        process_runs.append({"kind": kind, "trial": trial, "command": command,
                             "raw_json": str(path.relative_to(repo)), "raw_sha256": digest(path)})
        print(f"{stem}: heap={data['heap_report']} B, original proofs agree", flush=True)

    for n in args.sizes:
        for pattern in patterns:
            for profile in profiles:
                run("memory", 0, n, pattern, profile)
    for trial in range(args.trials):
        order = profiles[trial % len(profiles):] + profiles[:trial % len(profiles)]
        for n in args.sizes:
            for pattern in patterns:
                for profile in order:
                    run("timing", trial, n, pattern, profile)
    sources = sorted([here / "Cargo.toml", here / "Cargo.lock", here / "run.py",
                      *here.joinpath("src").rglob("*.rs"), native / "Cargo.toml", native / "Cargo.lock",
                      *native.joinpath("src").glob("*.rs")])
    evidence = {
        "kind": "matched-grouped-event-index-measurement",
        "scope": "in-memory event append plus native checkpoint publication, arbitrary original historical roots, full history proof generation and verification",
        "not_measured": ["end-to-end CT", "raw-source Merkle proofs", "signatures and independent full semantic replay",
                         "persistence to disk and recovery", "network serialization", "cold caches", "SOTA implementation"],
        "memory_unit": "exact requested live heap bytes; includes source payloads, unused capacity and pending jobs; excludes allocator metadata and RSS",
        "timing_allocator": "System, without allocation-counter instrumentation",
        "context": {"base_height": 2, "event_payload_bytes": 49, "linear_inverse_epsilon": 2,
                    "hash": "SHA-256", "warmup_per_query": 1, "samples_per_query": 5},
        "cpu": cpu, "available_cpus": available, "platform": platform.platform(),
        "cpuinfo": Path("/proc/cpuinfo").read_text().split("\n\n", 1)[0],
        "rustc": subprocess.check_output([str(toolchain / "rustc"), "-Vv"], text=True),
        "native_commit": subprocess.check_output(["git", "log", "-1", "--format=%H", "--", str(native)], cwd=repo, text=True).strip(),
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
        "sources_sha256": {str(path.relative_to(repo)): digest(path) for path in sources},
        "builds": build_evidence, "process_runs": process_runs,
        "all_cross_profile_proofs_identical": True, "all_reported_heaps_match_allocator": True,
        "cases": [cases[key] for key in sorted(cases)],
    }
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")


if __name__ == "__main__":
    main()
