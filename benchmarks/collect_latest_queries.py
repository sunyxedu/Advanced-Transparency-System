#!/usr/bin/env python3
"""Collect Rust latest-query measurements and independently reconstruct their checkpoints."""
import argparse
import hashlib
import json
import pathlib
import platform
import re
import statistics
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASES = [(1, 1), (64, 1), (64, 16), (64, 256), (64, 4096), (4096, 16)]


def be(x):
    return x.to_bytes(8, "big")


def tagged(tag, *parts):
    return hashlib.sha256(b"ATS/v2\0" + be(len(tag)) + tag + b"".join(be(len(p)) + p for p in parts)).digest()


def record_bytes(r):
    key, value = bytes(r["key"]), bytes(r["value"])
    return b"ATS-record-v2\0" + be(r["index"]) + be(len(key)) + key + be(len(value)) + value


def log_root(records):
    if not records:
        return hashlib.sha256(b"").digest()
    if len(records) == 1:
        return hashlib.sha256(b"\0" + record_bytes(records[0])).digest()
    split = 1 << ((len(records) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + log_root(records[:split]) + log_root(records[split:])).digest()


EMPTY = [bytes(32)] * 257
EMPTY[256] = tagged(b"map-empty")
for depth in range(255, -1, -1):
    EMPTY[depth] = tagged(b"map-node", EMPTY[depth + 1], EMPTY[depth + 1])


def head_hash(h):
    return tagged(b"map-leaf", bytes(h["key"]), be(h["count"]), bytes(h["chain"]))


def map_root(heads):
    nodes = {int.from_bytes(bytes(h["key"]), "big"): head_hash(h) for h in heads.values()}
    for depth in range(255, -1, -1):
        pairs = {}
        for index, value in nodes.items():
            pairs.setdefault(index >> 1, [EMPTY[depth + 1], EMPTY[depth + 1]])[index & 1] = value
        nodes = {i: tagged(b"map-node", *pair) for i, pair in pairs.items()}
    return nodes.get(0, EMPTY[0])


def verify_map(key, proof, root):
    address = tagged(b"key", key)
    head = proof["head"]
    if head is not None:
        assert bytes(head["key"]) == address and head["count"] > 0
    current = EMPTY[256] if head is None else head_hash(head)
    siblings = {s["depth"]: bytes(s["hash"]) for s in proof["siblings"]}
    assert list(siblings) == sorted(siblings) and len(siblings) == len(proof["siblings"])
    assert all(0 <= d < 256 and h != EMPTY[d + 1] for d, h in siblings.items())
    for depth in range(255, -1, -1):
        sibling = siblings.get(depth, EMPTY[depth + 1])
        bit = address[depth // 8] >> (7 - depth % 8) & 1
        current = tagged(b"map-node", sibling, current) if bit else tagged(b"map-node", current, sibling)
    assert current == bytes(root)


def collect(directory):
    runs = []
    checked_records = 0
    for seed in range(2900, 2903):
        raw = (directory / f"latest-queries-{seed}.json").read_bytes()
        run = json.loads(raw)
        assert run["all_checks_passed"] and run["seed"] == seed and not run["sota_claim"]
        assert [(f["distinct_keys"], f["versions"]) for f in run["fixtures"]] == (CASES if seed % 2 == 0 else CASES[::-1])
        for f in run["fixtures"]:
            u, versions, n = f["distinct_keys"], f["versions"], f["records"]
            assert n == u + versions - 1 and f["audit_records"] == n
            positions = {j * n // versions for j in range(versions)}
            records = []
            heads = {}
            predecessors = {}
            next_other = 1
            latest_record = None
            for i in range(n):
                key = 0 if i in positions else next_other
                if key:
                    next_other += 1
                record = {"index": i, "key": list(be(key)), "value": list(be(i ^ seed))}
                records.append(record)
                previous = bytes(heads[key]["chain"]) if key in heads else tagged(b"history-empty")
                count = heads[key]["count"] + 1 if key in heads else 1
                heads[key] = {"key": list(tagged(b"key", be(key))), "count": count,
                              "chain": list(tagged(b"history-step", previous, record_bytes(record)))}
                predecessors[key] = previous
                if key == 0:
                    latest_record = record
            assert len(heads) == u
            cp = f["checkpoint"]
            assert cp["log"]["size"] == n and bytes(cp["log"]["root"]) == log_root(records)
            assert bytes(cp["map_root"]) == map_root(heads)
            proof = f["latest_proof"]
            assert proof["map"]["head"] == heads[0]
            assert proof["latest"]["record"] == latest_record
            assert bytes(proof["latest"]["previous_chain"]) == predecessors[0]
            assert latest_record["index"] + 1 == f["suffix_start"] <= n
            assert f["extra_predecessor_hash_payload_bytes"] == 32 * u
            assert len(proof["map"]["siblings"]) == f["map_siblings"]
            verify_map(be(0), proof["map"], cp["map_root"])
            absence = f["absence_proof"]
            assert absence["latest"] is None and absence["map"]["head"] is None
            verify_map(be(2**64 - 1), absence["map"], cp["map_root"])
            assert len(f["rounds"]) == 20 and [r["round"] for r in f["rounds"]] == list(range(20))
            checked_records += n
        timing = (directory / f"latest-queries-{seed}.time").read_text()
        rss = int(re.search(r"(\d+)\s+maximum resident set size", timing)[1])
        runs.append({"output": run, "raw_json_sha256": hashlib.sha256(raw).hexdigest(),
                     "maximum_resident_set_bytes": rss, "time_output": timing})
    assert checked_records == 26199
    medians = []
    for u, v in CASES:
        fixtures = [f for r in runs for f in r["output"]["fixtures"] if (f["distinct_keys"], f["versions"]) == (u, v)]
        rows = [r for f in fixtures for r in f["rounds"]]
        assert len(rows) == 60
        medians.append({"distinct_keys": u, "versions": v, "records": u + v - 1,
                        **{k: statistics.median(r[k] for r in rows) for k in rows[0] if k != "round"},
                        "latest_json_bytes_range": [min(f["latest_json_bytes"] for f in fixtures), max(f["latest_json_bytes"] for f in fixtures)],
                        "history_json_bytes_range": [min(f["history_json_bytes"] for f in fixtures), max(f["history_json_bytes"] for f in fixtures)],
                        "audit_prove_ns_median": statistics.median(f["audit_prove_ns"] for f in fixtures),
                        "audit_verify_ns_median": statistics.median(f["audit_verify_ns"] for f in fixtures)})
    paths = ["src/dictionary.rs", "src/main.rs", "src/hash.rs", "src/trie.rs", "src/log.rs", "tests/latest.rs", "tests/cli.rs", "examples/latest_queries.rs", "benchmarks/collect_latest_queries.py", "Cargo.toml", "Cargo.lock"]
    command = lambda *args: subprocess.check_output(args, cwd=ROOT, text=True).strip()
    return {"study": "Final-link latest and suffix absence in the audited hash dictionary", "date": "2026-09-10",
            "baseline_commit": "61b2c9d", "environment": {"platform": platform.platform(), "rustc": command("rustc", "--version"),
            "machine": command("sysctl", "-n", "hw.model"), "memory_bytes": int(command("sysctl", "-n", "hw.memsize"))},
            "fingerprints": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in paths},
            "scope": {"sota_result": False, "forest_integration": False, "historical_map_acceleration": False,
                      "query_timing": "In-memory proof generation and verification; includes allocation but excludes destruction, serialization, checkpoint generation and correspondence auditing",
                      "order": "Sequential seeds 2900,2901,2902; reverse fixture order in odd process; alternate latest/history order by process and round; absence follows both",
                      "audit": "Full genesis-to-checkpoint correspondence replay is measured separately for each fixture",
                      "memory": "Whole process, including retained result JSON, full-history comparison proof, and generated full audit",
                      "extra_cache_payload": "32 bytes per current key head, not an allocator/RSS bound",
                      "json_sizes": "serde_json exchange bytes; includes record data and numeric arrays, not a compact binary protocol"},
            "validation": {"new_rust_tests": 5, "exhaustive_latest_queries": 576, "exhaustive_suffix_predicates": 2016,
                           "measured_latest_checks": 360, "measured_complete_history_checks": 360,
                           "measured_absence_checks": 360, "full_correspondence_audits": 18,
                           "independent_full_checkpoint_reconstructions": 18, "independent_map_proof_checks": 36,
                           "independently_reconstructed_records": checked_records},
            "medians_over_60_rounds": medians, "runs": runs}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    artifact = collect(args.directory)
    args.output.write_text(json.dumps(artifact, indent=2) + "\n")
    print(json.dumps({"bytes": args.output.stat().st_size, "sha256": hashlib.sha256(args.output.read_bytes()).hexdigest(),
                      "validation": artifact["validation"], "medians": artifact["medians_over_60_rounds"]}, indent=2))
