"""Check eager/scheduled digest-event proofs; no CT or performance claim."""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    command = [str(binary / "cargo"), "test", "--offline", "--manifest-path", str(here / "Cargo.toml"), "--target-dir", str(target)]
    result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="")
    raw = target.parent / "counter-tests.log"
    raw.write_text(result.stdout)
    summaries = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", result.stdout)
    sources = sorted([here / "Cargo.toml", here / "Cargo.lock", here / "check.py", *here.joinpath("src").glob("*.rs")])
    evidence = {"kind": "eager-and-scheduled-counter-group-historical-query-correctness",
                "scope": "counter rank proofs, resumable complete interval construction with exact step counts and per-stage pauses including atomic birth-reference copies, finite universal-hash algebra, linear group reconstruction, compressed exact-key directory with stable segmented postings and charged descriptor growth, source-closure interval slot reservation, birth certificates, original prefix queries, source inclusion, chronological extension, non-enumerating latest and suffix absence, cached peak-fold checkpoints, index hash-call ledger, streaming semantic replay plus an independent source oracle, forced collisions, malformed/tampered proofs, interrupted append rejection and native overflow limits",
                "checkpoint_format": "context-bound left peak fold with separately bound count; ats-counter/checkpoint/v2; separately bound deferred profile with original-count cover verification and shared-prefix fold caching",
                "small_historical_query_cases": 8020,
                "historical_extension_cases": 8515,
                "historical_source_inclusion_cases": 8385,
                "latest_cases": 576,
                "suffix_absence_cases": 2016,
                "historical_stability": "proofs and checkpoints rechecked after later appends",
                "trust_boundary": "query verifier requires authenticated and fully semantically audited checkpoint; a false-zero index with a self-consistent hash is deliberately accepted before independent replay rejects its root",
                "not_validated": ["audit certificate integration or durable auditor state", "general probability theorem or full-width independence proof", "independent uniform seed sampling", "streaming independent semantic replay of scheduled release transcripts", "general CT parsing and authentication", "independent live-allocation counter", "production wall-clock latency", "performance", "novelty"],
                "exit_code": result.returncode,
                "test_runs": [{"status": status, "passed": int(passed), "failed": int(failed), "ignored": int(ignored)} for status, passed, failed, ignored in summaries],
                "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "command": command, "raw_log": str(raw.relative_to(repo)),
                "raw_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
                "sources_sha256": {str(p.relative_to(here)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
