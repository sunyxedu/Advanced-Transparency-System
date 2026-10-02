"""Matched actual raw proof encoding and structural work; no timing claim."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


BACKENDS = ["persistent", "compact3k2", "compact4k2", "compact3k4", "compact16k2"]
PATTERNS = ["fresh", "hot", "mixed4096", "fanout"]
VALIDATION = [0, 1, 2, 37, 145]
SCREEN = [4099, 65539]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def labels(i, pattern):
    if pattern == "fresh":
        return [i]
    if pattern == "hot":
        return [0]
    if pattern == "mixed4096":
        return [i % 4096]
    return [] if i % 8 == 0 else [0] * 8 if i % 8 == 1 else [0, 1 + i % 4096, 1 + i % 4096]


def raw(i, pattern):
    ids = labels(i, pattern)
    return bytes([1, len(ids)]) + b"".join(v.to_bytes(8, "big") for v in ids) + i.to_bytes(8, "big") + bytes([0, 255, 0, 255, 0, 0, 1, 0])


def source_oracle(count, pattern):
    roots = {}
    frontier = []
    events = 0
    wanted = sorted({0, min(count, 1), count // 4, count // 2, max(0, count - 1), count})
    for prefix in range(count + 1):
        if prefix in wanted:
            # Fold largest-to-smallest peaks from the right, matching the RFC's
            # unbalanced right edge independently of the production archive.
            peaks = [value for value in reversed(frontier) if value is not None]
            root = hashlib.sha256(b"").digest() if not peaks else peaks[-1]
            for value in reversed(peaks[:-1]):
                root = hashlib.sha256(b"\x01" + value + root).digest()
            roots[prefix] = (events, root.hex())
        if prefix < count:
            events += 1 + len(set(labels(prefix, pattern)))
            value = hashlib.sha256(b"\x00" + raw(prefix, pattern)).digest()
            height = 0
            while height < len(frontier) and frontier[height] is not None:
                value = hashlib.sha256(b"\x01" + frontier[height] + value).digest()
                frontier[height] = None
                height += 1
            if height == len(frontier):
                frontier.append(value)
            else:
                frontier[height] = value
    return wanted, roots


def query_oracle(count, pattern, prefixes):
    answers = {}
    for prefix in prefixes:
        keys = sorted({0, 17, 4095, max(0, prefix - 1), max(0, count - 1), (1 << 64) - 1})
        for label in keys:
            positions = [i for i in range(prefix) if label in labels(i, pattern)]
            for mode in ["history", "latest"]:
                returned = positions if mode == "history" else positions[-1:]
                h = hashlib.sha256(b"ats-raw-query/answer-fixture/v1\0" + len(returned).to_bytes(8, "big"))
                payload = 0
                for i in returned:
                    value = raw(i, pattern)
                    h.update(i.to_bytes(8, "big") + len(value).to_bytes(8, "big") + value)
                    payload += len(value)
                thresholds = [] if mode == "history" else sorted({0, prefix // 2, prefix} | ({positions[-1], positions[-1] + 1} if positions else set()))
                accepted = sum(not positions or positions[-1] < start for start in thresholds)
                answers[prefix, label, mode] = (h.hexdigest(), len(returned), payload, thresholds, accepted)
    return answers


def check_result(rows, backend, pattern, count, prefixes, roots, answers):
    setup, complete = rows[0], rows[-1]
    assert setup["kind"] == "setup" and complete["kind"] == "complete" and complete["passed"]
    assert (setup["backend"], setup["pattern"], setup["raw_records"], setup["prefixes"]) == (backend, pattern, count, prefixes)
    assert setup["mapped_events"] == roots[count][0]
    queries, checkpoints, extensions = {}, {}, {}
    for row in rows[1:-1]:
        if row["kind"] == "checkpoint":
            prefix = row["prefix"]
            assert prefix not in checkpoints and (row["events"], row["source_root"]) == roots[prefix]
            checkpoints[prefix] = row
        elif row["kind"] == "query":
            key = row["prefix"], row["label"], row["mode"]
            assert key not in queries and row["round_trip_verified"]
            digest, records, payload, thresholds, accepted = answers[key]
            shape, work = row["shape"], row["work"]
            assert (row["answer_sha256"], shape["returned_records"], shape["raw_payload_bytes"], row["suffix_thresholds"], row["accepted_suffixes"]) == (digest, records, payload, thresholds, accepted)
            assert shape["wire_bytes"] == shape["non_raw_bytes"] + payload
            assert (work["metadata_lookups"], work["returned_bytes"]) == (records, payload)
            if backend == "persistent":
                expected = (67 + 64 * records if row["mode"] == "history" else 52 + 24 * records) + payload
                expected += 112 * shape["map_terminal"] + 34 * shape["map_depth"]
                assert shape["wire_bytes"] == expected
                assert work["index"]["branch_reads"] == shape["map_depth"] <= 256
            else:
                nodes = sum(shape[name] for name in ["leaf", "pair", "dense", "small", "zero", "group", "split"])
                assert nodes == work["extraction_nodes"] == work["index"]["visited"] == shape["cover_roots"] + 2 * shape["split"]
                assert work["index"]["counter_openings"] == shape["counter_openings"] + shape["split"]
                assert shape["same_counter_block"] <= shape["counter_openings"]
                assert shape["explicit_occurrences"] <= records and shape["max_split_depth"] <= 64
            queries[key] = row
        elif row["kind"] == "extension":
            pair = row["old"], row["new"]
            assert pair not in extensions and row["round_trip_verified"]
            extra = 80 if backend == "persistent" else 24
            assert row["wire_bytes"] == 18 + extra + 32 * sum(row[k] for k in ["source_hashes", "old_roots", "suffix_roots"]) + 33 * row["merge_labels"]
            extensions[pair] = row
        else:
            raise AssertionError(row)
    assert set(queries) == set(answers) and set(checkpoints) == set(prefixes)
    assert set(extensions) == {(a, b) for a in prefixes for b in prefixes if a <= b}
    assert complete["queries"] == len(queries) and complete["extensions"] == len(extensions)
    assert complete["suffix_checks"] == sum(len(a[3]) for a in answers.values())
    return queries, checkpoints, extensions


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
    assert sha(repo / correctness["raw_log"]) == correctness["raw_sha256"]
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    raw_dir = repo / "tmp/counter-certificate-2026-10-02/matched-raw-queries"
    raw_dir.mkdir(parents=True, exist_ok=True)
    build = [str(binary / "cargo"), "build", "--release", "--offline", "--manifest-path", str(native / "Cargo.toml"), "--target-dir", str(target), "--example", "raw_query_screen"]
    result = subprocess.run(build, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (raw_dir / "build.log").write_text(result.stdout)
    assert result.returncode == 0 and "warning:" not in result.stdout, result.stdout
    executable = target / "release/examples/raw_query_screen"
    records = []
    for phase, lengths in [("validation", VALIDATION), ("screen", SCREEN)]:
        for count in lengths:
            for pattern in PATTERNS:
                prefixes, roots = source_oracle(count, pattern)
                answers = query_oracle(count, pattern, prefixes)
                reference = None
                for backend in BACKENDS:
                    command = [str(executable), backend, pattern, str(count)]
                    stem = raw_dir / f"{phase}-{backend}-{pattern}-{count}"
                    stdout, stderr = stem.with_suffix(".jsonl"), stem.with_suffix(".stderr")
                    result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    stdout.write_text(result.stdout)
                    stderr.write_text(result.stderr)
                    assert result.returncode == 0 and not result.stderr, (command, result.returncode, result.stderr)
                    rows = [json.loads(line) for line in result.stdout.splitlines()]
                    queries, checkpoints, extensions = check_result(rows, backend, pattern, count, prefixes, roots, answers)
                    if reference is not None:
                        for key, row in queries.items():
                            other = reference[0][key]
                            assert row["answer_sha256"] == other["answer_sha256"]
                            for field in ["raw_payload_bytes", "returned_records"]:
                                assert row["shape"][field] == other["shape"][field]
                        for key, row in extensions.items():
                            assert row["source_hashes"] == reference[2][key]["source_hashes"]
                    else:
                        reference = queries, checkpoints, extensions
                    records.append({"phase": phase, "command": command, "rows": rows,
                                    "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                                    "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)})
                    print(json.dumps({"phase": phase, "backend": backend, "pattern": pattern, "raw_records": count,
                                      "queries": len(queries), "extensions": len(extensions), "passed": True}), flush=True)
    dependency = repo / "research/grouped_catalog/native"
    sources = sorted([Path(__file__).resolve(), native / "Cargo.toml", native / "Cargo.lock", native / "test-evidence.json",
                      native / "examples/raw_query_screen.rs", *native.joinpath("examples/support").glob("raw_query_*.rs"),
                      *native.joinpath("src").glob("*.rs"), dependency / "Cargo.toml", dependency / "Cargo.lock", *dependency.joinpath("src").rglob("*.rs")])
    evidence = {"kind": "matched-raw-encoded-proof-and-structural-query-screen", "passed": True,
                "scope": "same original raw boundaries, mapper/source bytes, output semantics, backend profiles and seed fixtures as pinned capacity screen; queries executed after complete future construction",
                "profiles": BACKENDS, "patterns": PATTERNS, "validation_lengths": VALIDATION, "screen_lengths": SCREEN,
                "validation_processes": len(VALIDATION) * len(BACKENDS) * len(PATTERNS), "screen_processes": len(SCREEN) * len(BACKENDS) * len(PATTERNS),
                "wire": "uncompressed ATSRAW01 real encoding/decoding and detached verification; all typed fields retained; independent proof-field arithmetic matches wire length; non_raw_bytes subtracts only actual returned raw payload bytes",
                "work": "every RawQueryWork field plus actual proof-shape counts; backend-specific counters remain separate; outer_recomputed_hashes excludes counter-tree leaf reconstruction; counts are not total verifier hashing or execution time",
                "oracle": "independent Python raw fixture bytes, RFC source-root frontier, mapped counts and query scans; Rust checks every returned original position/raw byte string, canonical round trip, detached history/latest/suffix/paired-extension verification",
                "certificate_scope": {"premise": "both queried endpoint checkpoints authenticated and fully semantically audited; codec/certificate correctness exercised in native suite, signature performance not measured here",
                                      "uncached_q3_certificate_wire_bytes": {"persistent": 10034, "compact": 10040}, "policy_and_public_keys": "pinned external state", "retained_certificates": 0},
                "randomness": "same deterministic SHA-derived public interval fixtures as capacity screen; no independent uniform sampling or probabilistic runtime validation",
                "not_validated": ["execution time or throughput", "query allocator footprint", "minimum possible proof encoding", "new cryptographic security proof", "production CT parsing or RFC STH", "full streaming-auditor resource optimum", "novelty or SOTA improvement"],
                "build_command": build, "build_log": str((raw_dir / "build.log").relative_to(repo)), "build_log_sha256": sha(raw_dir / "build.log"),
                "executable_sha256": sha(executable), "rustc": subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True),
                "records": records, "sources_sha256": {str(p.relative_to(repo)): sha(p) for p in sources}}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "processes": len(records), "queries": sum(r["rows"][-1]["queries"] for r in records),
                      "extensions": sum(r["rows"][-1]["extensions"] for r in records), "evidence": str(args.evidence)}), flush=True)


if __name__ == "__main__":
    main()
