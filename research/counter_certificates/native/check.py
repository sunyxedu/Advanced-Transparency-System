"""Check counter, bucket and occurrence-group primitives; no full log or performance claim."""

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
    evidence = {"kind": "authenticated-counter-group-primitive-correctness",
                "scope": "exact counter openings via two authenticated rank paths, explicit-bit oracle, immutable roots, malformed proof rejection, native overflow limits, exhaustive pairwise-independence checks for a two-limb two-bit hash family, native seed encoding/range fixtures, and linear group reconstruction against independent recursive dyadic partitions",
                "not_validated": ["complete counter/group log relation", "semantic replay and group certificates", "general probability theorem or full-width independence proof", "independent uniform seed sampling", "resumable append controller", "general CT parsing and authentication", "performance", "novelty"],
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
