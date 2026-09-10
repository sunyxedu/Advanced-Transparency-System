#!/usr/bin/env python3
"""Assemble retained Rust outputs and independently replay their SHA-512 transcripts."""
import argparse
import hashlib
import json
import pathlib
import platform
import re
import statistics
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOMAIN = b"ATS-GEOMETRIC-PREFIX-FS-v1\x00"
FIELD = 52435875175126190479447740508185965837690552500527637822603658699938581184513


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def assemble(directory):
    runs = []
    independent_hashes = 0
    parsed_key_entries = 0
    for seed in range(2800, 2803):
        path = directory / f"detached-geometric-{seed}.json"
        raw = path.read_bytes()
        run = json.loads(raw)
        assert run["seed"] == seed and run["all_checks_passed"]
        assert not run["production_setup"] and not run["sota_claim"]
        assert bytes.fromhex(run["domain_hex"]) == DOMAIN and int(run["field_modulus"]) == FIELD
        assert run["proof_bytes"] == 48 and run["statement_bytes"] == 136
        assert [f["width"] for f in run["fixtures"]] == ([16, 64] if seed % 2 == 0 else [64, 16])
        for f in run["fixtures"]:
            b, q = f["width"], f["q"]
            assert q == b + 1
            key = bytes.fromhex(f["parameter_encoding_hex"])
            assert len(key) == f["parameter_encoding_bytes"] == 194 * q + 101
            assert int.from_bytes(key[:4], "little") == q
            cursor = 4
            for k in range(2 * q + 1):
                available = key[cursor]
                assert available == int(k != q + 1)
                cursor += 1 + 48 * available
                parsed_key_entries += 1
            assert len(key) - cursor == 96 * (q + 1)
            parsed_key_entries += q + 1
            assert f["verifier_g2_points"] == q + 1
            assert f["ordinary_history_points"] == b * (b + 1) // 2
            assert f["commitment_history_points"] == b + 1
            assert f["working_points_after_full"] == 0 and f["retained_record_scalars"] == b
            assert len(f["append_ns"]) == b and len(f["rounds"]) == 12
            for r in f["rounds"]:
                statement = bytes.fromhex(r["statement_hex"])
                assert len(statement) == 136 and len(bytes.fromhex(r["proof_hex"])) == 48
                assert int.from_bytes(statement[:8], "little") == seed
                assert int.from_bytes(statement[8:16], "little") == r["round"]
                assert statement[16:32] == bytes(16)
                assert int.from_bytes(statement[32:36], "little") == r["m"]
                assert int.from_bytes(statement[36:40], "little") == r["n"]
                assert 0 < r["m"] < r["n"] <= b
                raw_input = DOMAIN + key + statement
                assert len(raw_input) == 194 * q + 264
                digest = hashlib.sha512(raw_input).digest()
                assert digest.hex() == r["hash_hex"]
                assert (int.from_bytes(digest, "little") % FIELD).to_bytes(32, "little").hex() == r["challenge_hex"]
                independent_hashes += 1
        timing = (directory / f"detached-geometric-{seed}.time").read_text()
        rss = int(re.search(r"(\d+)\s+maximum resident set size", timing)[1])
        runs.append({"raw_json_sha256": hashlib.sha256(raw).hexdigest(), "output": run,
                     "maximum_resident_set_bytes": rss, "time_output": timing})
    model_raw = (directory / "detached-geometric-model.json").read_bytes()
    model = json.loads(model_raw)
    assert model["all_checks_passed"] and model["root_bound_fixtures"] == 8704
    assert model["direct_case_fixtures"] == 5168 and model["raw_output_equation_evaluations"] == 3551232
    assert independent_hashes == 72 and parsed_key_entries == 750
    medians = []
    for b in (16, 64):
        fixtures = [f for run in runs for f in run["output"]["fixtures"] if f["width"] == b]
        for family in ("early", "middle", "adjacent", "historical"):
            rows = [r for f in fixtures for r in f["rounds"] if r["family"] == family]
            assert len(rows) == 9
            medians.append({"width": b, "family": family, "m": rows[0]["m"], "n": rows[0]["n"],
                            **{k: statistics.median(r[k] for r in rows)
                               for k in ("prove_ns", "verify_ns", "digest_ns", "coefficient_ns")}})
    earlier = directory / "detached-geometric-before-canonical.json"
    excluded = []
    if earlier.exists():
        excluded.append({"reason": "The final decoder also re-encodes each parsed G1 point and requires exact byte equality; these earlier runs lack that added check and are excluded from all final medians.",
                         "artifact_sha256": hashlib.sha256(earlier.read_bytes()).hexdigest(),
                         "artifact": json.loads(earlier.read_bytes())})
    files = ["Cargo.toml", "Cargo.lock", "benchmarks/recursive-compiler/Cargo.toml",
             "benchmarks/recursive-compiler/Cargo.lock",
             "benchmarks/recursive-compiler/examples/detached_geometric_prefix.rs",
             "benchmarks/recursive-compiler/examples/detached_geometric_model.rs",
             "benchmarks/recursive-compiler/collect_detached_geometric.py"]
    return {"study": "Detached geometric prefix relation; classical ROM reduction without AGM",
            "date": "2026-09-10", "baseline_commit": "7cfa773",
            "environment": {"rustc": command("rustc", "--version"), "platform": platform.platform(),
                            "model": command("sysctl", "-n", "hw.model"),
                            "memory_bytes": int(command("sysctl", "-n", "hw.memsize")),
                            "macos": command("sw_vers", "-productVersion")},
            "fingerprints": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in files},
            "scope": {"general_log_sota": False, "root_backend_added": False,
                      "production_setup": False, "unconditional_security": False,
                      "security_model": "Classical ROM, exact punctured-power assumption, resettable classical adversary",
                      "tests_are_security_proof": False,
                      "independent_replay": "Python hashlib, integer field reduction and structural counts; not group equations",
                      "timing_order": "Sequential processes 2800,2801,2802; width order reversed in odd process; prover, verifier, digest, coefficient control fixed order",
                      "prover_timing": "Decode statement, match local commitments, hash, reject zero denominator, combine historical witnesses, serialize proof",
                      "verifier_timing": "Decode statement and proof, hash, reject zero denominator, two-term pairing equation",
                      "digest_timing": "Clone preabsorbed SHA512 state, absorb 136 statement bytes, finalize; no field reduction",
                      "append_timing": "Ordinary witness and commitment updates, allocation and normalization; excludes independent coefficient reconstruction",
                      "memory": "Whole process including parameters, verifier copy, histories, raw field values, serialized keys and retained output JSON",
                      "no_matched_baseline": "Previous geometric benchmark also maintained a monomial cache; this benchmark does not"},
            "validation": {"rust_tests": 4, "small_history_detached_proofs": 192,
                           "small_history_independent_commitments": 64,
                           "measured_detached_proofs": 72, "measured_coefficient_equalities": 72,
                           "measured_independent_commitments": 240, "parameter_consistency_pairing_equations": 726,
                           "independent_raw_hash_replays": independent_hashes,
                           "parsed_parameter_entries_including_holes": parsed_key_entries,
                           "stable_clippy": "pass", "rust_1_85_check": "pass"},
            "finite_model": {"output": model, "raw_json_sha256": hashlib.sha256(model_raw).hexdigest()},
            "median_nanoseconds_over_nine_rounds": medians, "runs": runs, "excluded_earlier_run_sets": excluded}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    artifact = assemble(args.directory)
    args.output.write_text(json.dumps(artifact, indent=2) + "\n")
    print(json.dumps({"output": str(args.output), "bytes": args.output.stat().st_size,
                      "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest(),
                      "validation": artifact["validation"]}, indent=2))
