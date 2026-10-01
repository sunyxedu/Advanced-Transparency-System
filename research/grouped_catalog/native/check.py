"""Run the grouped-catalog correctness checks; no timing benchmark is performed."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path


def main():
    here = Path(__file__).resolve().parent
    repo = here.parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-bin", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    toolchain = args.toolchain_bin
    if toolchain is None and shutil.which("cargo") is None:
        candidate = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
        if candidate.is_dir():
            toolchain = candidate
    environment = os.environ.copy()
    cached_cargo = repo / "tmp/research-toolchain/cargo"
    if cached_cargo.is_dir():
        environment.setdefault("CARGO_HOME", str(cached_cargo))
    if toolchain is not None:
        toolchain = toolchain.resolve()
        cargo, rustc = str(toolchain / "cargo"), str(toolchain / "rustc")
        environment.update(RUSTC=rustc, RUSTDOC=str(toolchain / "rustdoc"))
    else:
        cargo = shutil.which("cargo")
        rustc = environment.get("RUSTC") or shutil.which("rustc")
        if not cargo or not rustc:
            parser.error("provide --toolchain-bin or put cargo and rustc on PATH")
    target = repo / "tmp/grouped-catalog-2026-09-23/native-target"
    command = [cargo, "test", "--offline", "--manifest-path", str(here / "Cargo.toml"),
               "--target-dir", str(target)]
    result = subprocess.run(command, env=environment, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="")
    raw = target.parent / "native-tests.log"
    raw.write_text(result.stdout)
    summaries = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", result.stdout)
    evidence = {
        "kind": "packed-catalog-routing-correctness",
        "scope": "bounded historical index and independent semantic replay; capacity-independent linear-space helper layout with banded routing, arbitrary-target transport, complete interval quotas and stopped-stream historical queries; raw-source Merkle paths; native ML-DSA-44 source/replay certificates under a pinned distinct-key quorum; original historical results/extensions, omission and certificate-splicing rejection; native work/memory accounting",
        "not_validated": ["complete transparency-log protocol", "OS allocator latency or growing-word RAM implementation",
                          "owner protocol", "durable anti-rollback signing state, key rotation and deployment trust",
                          "CT STH authentication and concrete general CT incidence parser", "wire transport and freshness policy",
                          "cryptographic library audit or end-to-end post-quantum security level",
                          "full protocol security", "performance", "novelty"],
        "exit_code": result.returncode,
        "test_runs": [{"status": status, "passed": int(passed), "failed": int(failed),
                       "ignored": int(ignored)} for status, passed, failed, ignored in summaries],
        "machine": platform.machine(),
        "rustc": subprocess.check_output([rustc, "-Vv"], text=True, env=environment),
        "cargo_arguments": command[1:],
        "cargo_home": environment.get("CARGO_HOME"),
        "raw_log": str(raw.relative_to(repo)),
        "raw_log_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(),
        "sources_sha256": {
            str(path.relative_to(here)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted([here / "Cargo.toml", here / "Cargo.lock", here / "check.py",
                                *here.joinpath("src").glob("*.rs")])
        },
    }
    if args.evidence:
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
