"""Matched certified raw wire proofs and instrumented component latency."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess

from check_raw_queries import source_oracle, query_oracle, raw, labels

BACKENDS = ["persistent", "capped"]
PATTERNS = ["fresh", "hot", "mixed4096", "fanout"]
PHASES = [("validation", [0, 2, 37, 225], 1), ("screen", [4099, 65539], 3)]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stats(values):
    values = sorted(values)
    n = len(values)
    quantile = lambda p: values[(n * p + 99) // 100 - 1] if n else 0
    return dict(samples=n, sum_ns=sum(values), min_ns=values[0] if n else 0,
                median_ns=quantile(50), p95_ns=quantile(95), p99_ns=quantile(99), max_ns=values[-1] if n else 0)


def samples(values, n=3):
    assert len(values) == n and all(type(v) is int and v >= 0 for v in values)


def geometry(count, pattern, prefixes):
    # Literal marker-first, sorted hashed-label Events and canonical snapshot cuts.
    # Only requested labels are retained for the answer-position/count oracle.
    wanted = {0, 17, 4095, max(0, count - 1), 2**64 - 1}
    wanted.update(max(0, n - 1) for n in prefixes)
    seen, heads, result = set(), {}, {}
    event_count = stage = stage_distinct = cut = cut_distinct = 0
    next_stage = 1
    key_hash = lambda v: hashlib.sha256(b"ats-raw/key/v1\0" + bytes([41]) * 32 + (8).to_bytes(8, "big") + v.to_bytes(8, "big")).digest()
    for n in range(count + 1):
        if n:
            values = [None] + sorted(set(labels(n - 1, pattern)), key=key_hash)
            for value in values:
                seen.add(value)
                if value in wanted:
                    heads[value] = (event_count, heads.get(value, (0, 0))[1] + 1)
                event_count += 1
                if event_count == next_stage:
                    cut, cut_distinct = stage, stage_distinct
                    stage, stage_distinct = event_count, len(seen)
                    next_stage = stage + max(1, stage_distinct)
        if n in prefixes:
            result[n] = ({"event_count": event_count, "distinct": len(seen), "stage_start": stage,
                          "stage_distinct": stage_distinct, "snapshot_cut": cut, "snapshot_distinct": cut_distinct}, dict(heads))
    return result


def validate(rows, backend, pattern, count, prefixes, roots, answers, capacity, geometry):
    setup, complete = rows[0], rows[-1]
    assert setup["kind"] == "setup" and complete["kind"] == "complete" and complete["passed"]
    assert (setup["backend"], setup["pattern"], setup["raw_records"], setup["prefixes"]) == (backend, pattern, count, prefixes)
    assert (setup["repeats"], setup["auditors"], setup["public_key_bytes"]) == (3, 3, 5 * 1312)
    samples(setup["timer_samples_ns"], 1000)
    assert setup["timer_overhead"] == stats(setup["timer_samples_ns"])
    by_kind = {}
    for r in rows[1:-1]:
        by_kind.setdefault(r["kind"], []).append(r)
    assert set(by_kind) <= {"certificate", "construction", "construction_samples", "query", "extension", "source"}
    assert len(by_kind["construction"]) == len(by_kind["construction_samples"]) == 1
    c, ts = by_kind["construction"][0], by_kind["construction_samples"][0]
    assert c["mapped_events"] == roots[count][0]
    for field in ["produce", "transcript", "transcript_drop"]:
        samples(ts[field + "_ns"], count)
        assert c[field] == stats(ts[field + "_ns"])
    assert len(ts["audit_ns"]) == len(c["audit"]) == 3
    for a, values in zip(c["audit"], ts["audit_ns"]):
        samples(values, count)
        assert a == stats(values)
    assert c["producer_index_hashes"] == capacity["producer"]["append_index_hashes"]
    assert c["producer_interval_steps"] == capacity["producer"]["interval_steps"]
    assert c["audit_index_hashes"] == [capacity["audit"]["append_index_hashes"]] * 3
    assert c["audit_interval_steps"] == [capacity["audit"]["interval_steps"]] * 3
    assert c["seed_requests"] == capacity["transcript"]["seed_requests"]
    certs = {}
    cert_bytes = 10034 if backend == "persistent" else 10036
    for r in by_kind["certificate"]:
        n = r["prefix"]
        assert n not in certs and (r["events"], r["source_root"]) == roots[n]
        assert r["wire_bytes"] == cert_bytes and r["signature_checks"] == 4 and r["source_sign_ns"] >= 0
        for field in ["attest_ns", "encode_ns", "decode_ns", "authenticate_ns"]:
            samples(r[field])
        certs[n] = r
    assert set(certs) == set(prefixes)
    assert bytes.fromhex(certs[count]["index_root"]) == bytes(capacity["index_root"])
    assert c["retained_certificate_wire_bytes"] == len(prefixes) * cert_bytes
    queries, extensions, sources = {}, {}, {}
    for r in by_kind["query"]:
        key = r["prefix"], r["label"], r["mode"]
        assert key not in queries and r["round_trip_verified"] and r["certificate_wire_bytes"] == cert_bytes
        digest, returned, payload, thresholds, accepted = answers[key]
        s, w = r["shape"], r["work"]
        assert (r["answer_sha256"], s["returned_records"], s["raw_payload_bytes"], r["suffix_thresholds"], r["accepted_suffixes"]) == (digest, returned, payload, thresholds, accepted)
        assert s["wire_bytes"] == s["non_raw_bytes"] + payload and (w["metadata_lookups"], w["returned_bytes"]) == (returned, payload)
        for field in ["generate_ns", "encode_ns", "decode_ns", "verify_cached_ns"]:
            samples(r[field])
        samples(r["suffix_verify_cached_ns"], len(thresholds))
        if backend == "persistent":
            size = (67 + 64 * returned if r["mode"] == "history" else 52 + 24 * returned) + payload
            assert s["wire_bytes"] == size + 112 * s["map_terminal"] + 34 * s["map_depth"]
            assert w["index"]["branch_reads"] == s["map_depth"] <= 256
        else:
            exclusions = s["exclusion_leaf"] + s["exclusion_empty"] + s["exclusion_occupied"]
            assert w["extraction_nodes"] == 1
            assert w["index"]["exclusions"] == exclusions
            assert w["index"]["opening_blocks"] == 2 * s["packed_openings"]
            assert w["index"]["opening_siblings"] == s["packed_siblings"]
            assert s["packed_openings"] == s["exclusion_empty"] + 2 * s["exclusion_occupied"]
            assert w["index"]["path_steps"] == s["anchor_steps"] + s["owner_steps"]
            assert w["index"]["directory_branches"] <= 256
            assert w["index"]["posting_comparisons"] <= certs[r["prefix"]]["events"].bit_length() + 1
            assert s["anchor_steps"] == s["anchor_plain"] + s["anchor_full"]
            assert w["index"]["plain_steps"] == s["anchor_plain"]
            assert w["index"]["full_steps"] == s["anchor_full"] + s["owner_steps"]
            assert w["index"]["snapshot_openings"] == s["snapshot_openings"]
            assert w["index"]["snapshot_path_steps"] == s["snapshot_siblings"]
            gap = (41 + 120 * s["anchor"] + 2 * s["anchor_steps"] + 72 * s["anchor_full"] + 32 * s["earlier_siblings"]
                   + 113 * s["exclusion_leaf"] + 234 * s["exclusion_empty"] + 450 * s["exclusion_occupied"]
                   + 104 * s["owner_steps"] + 32 * s["packed_siblings"])
            snapshot = s["snapshot_claim"] + 2 * s["snapshot_absent"] + 128 * s["snapshot_openings"] + 32 * s["snapshot_siblings"]
            query = 113 + gap + snapshot
            size = query + (26 + 64 * returned if r["mode"] == "history" else 11 + 24 * returned)
            assert s["wire_bytes"] == size + payload
            assert s["explicit_occurrences"] == (returned if r["mode"] == "history" else 0)
            assert s["recent_claim"] + s["snapshot_claim"] == 1
            assert s["snapshot_empty"] + s["snapshot_present"] + s["snapshot_absent"] == s["snapshot_claim"]
            assert s["snapshot_openings"] == s["snapshot_present"] + s["snapshot_before"] + s["snapshot_after"]
            state, heads = geometry[r["prefix"]]
            for field, value in state.items():
                assert s[field] == value, (r["prefix"], field)
            head = heads.get(r["label"])
            assert (s["answer_head"], s["answer_position"], s["answer_count"]) == ((1, *head) if head else (0, 0, 0))
            assert s["recent_claim"] == int(head is not None and head[0] >= s["snapshot_cut"])
            assert w["index"]["posting_search_width"] <= state["event_count"] - state["snapshot_cut"]
            assert w["index"]["posting_comparisons"] <= (state["event_count"] - state["snapshot_cut"] + 1).bit_length()
            age = state["event_count"] - head[0] - 1 if head else state["event_count"]
            h = (min(age + 2, state["distinct"] + 2) - 1).bit_length()
            assert w["index"]["source_reads"] + w["index"]["node_reads"] + w["index"]["table_reads"] <= 128 * h * h
            assert w["index"]["hashes"] <= 128 * h * h
            assert w["index"]["prefix_record_reads"] <= 12 * h + 1
        queries[key] = r
    assert set(queries) == set(answers)
    for r in by_kind["extension"]:
        key = r["old"], r["new"]
        assert key not in extensions and r["round_trip_verified"]
        extra = 80 if backend == "persistent" else 248
        assert r["merge_labels"] == r["plain_merges"] + r["full_merges"]
        assert r["wire_bytes"] == 18 + extra + 32 * sum(r[f] for f in ["source_hashes", "old_roots", "suffix_roots"]) + r["plain_merges"] + 73 * r["full_merges"]
        assert r["uncached_certificate_wire_bytes"] == cert_bytes * (1 if key[0] == key[1] else 2)
        for field in ["generate_ns", "encode_ns", "decode_ns", "verify_cached_ns"]:
            samples(r[field])
        extensions[key] = r
    assert set(extensions) == {(a, b) for a in prefixes for b in prefixes if a <= b}
    for r in by_kind.get("source", []):
        key = r["prefix"], r["position"]
        assert key not in sources and r["hash_payload_bytes"] == 32 * r["sibling_hashes"]
        assert r["raw_bytes"] == len(raw(key[1], pattern))
        for field in ["generate_ns", "verify_cached_ns"]:
            samples(r[field])
        sources[key] = r
    assert set(sources) == {(n, i) for n in prefixes if n for i in {0, n // 2, n - 1}}
    assert (complete["queries"], complete["extensions"], complete["sources"], complete["certificates"], complete["suffix_checks"]) == (
        len(queries), len(extensions), len(sources), len(certs), sum(len(a[3]) for a in answers.values()))
    return queries, extensions, certs


def main():
    here = Path(__file__).resolve().parent
    repo, native = here.parents[1], here / "native"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    correctness_path = native / "test-evidence.json"
    correctness = json.loads(correctness_path.read_text())
    assert correctness["exit_code"] == 0 and correctness["test_runs"][0]["passed"] >= 281
    sources = [Path(__file__), here / "check_raw_queries.py", correctness_path,
               native / "examples/capped_raw_latency_screen.rs", native / "examples/support/capped_raw_query_shape.rs"]
    for field, base in [("sources_sha256", native), ("compiled_example_sources_sha256", native), ("local_dependency_sources_sha256", repo)]:
        for name, digest in correctness[field].items():
            assert sha(base / name) == digest, name
            sources.append(base / name)
    assert sha(repo / correctness["raw_log"]) == correctness["raw_sha256"]
    pinned = {}
    for commit, path in [("c7676d3", here / "capped-raw-capacity-evidence.json"), ("6c8c01a", here / "raw-query-evidence.json")]:
        value = subprocess.check_output(["git", "show", f"{commit}:{path.relative_to(repo)}"], cwd=repo)
        assert path.read_bytes() == value
        previous = json.loads(value)
        assert previous["passed"]
        for name, digest in previous["sources_sha256"].items():
            assert hashlib.sha256(subprocess.check_output(["git", "show", f"{commit}:{name}"], cwd=repo)).hexdigest() == digest, name
        sources.append(path)
        pinned[commit] = (previous, {"commit": subprocess.check_output(["git", "rev-parse", commit], cwd=repo, text=True).strip(),
                                  "evidence": str(path.relative_to(repo)), "sha256": sha(path)})
    capacities = {(r["result"]["backend"], r["result"]["pattern"], r["result"]["common"]["raw_records"]): r["result"] for r in pinned["c7676d3"][0]["records"]}
    prior_queries = {(r["rows"][0]["pattern"], r["rows"][0]["raw_records"]): r["rows"] for r in pinned["6c8c01a"][0]["records"] if r["rows"][0]["backend"] == "persistent"}
    fingerprints = {str(p.relative_to(repo)): sha(p) for p in sources}
    toolchain = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(toolchain / "rustc"), RUSTDOC=str(toolchain / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    raw_dir = repo / "tmp/capped-raw-latency-2026-10-03" / stamp
    raw_dir.mkdir(parents=True, exist_ok=False)
    affinity = sorted(os.sched_getaffinity(0))
    cpu = affinity[0]
    cpu_info = Path("/proc/cpuinfo").read_text()
    governor = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor")
    evidence = {
        "kind": "capped-persistent-certified-raw-wire-and-component-latency", "passed": False,
        "profiles": BACKENDS, "patterns": PATTERNS, "phases": PHASES, "expected_processes": 80,
        "timing_scope": "Instant component intervals, all per-record samples retained in raw output; no allocator instrumentation; fixture creation, independent checks, reporting and timing-vector maintenance excluded; transcript destruction separate; query buffers freed outside operation intervals; no network or deployment throughput claim",
        "geometry_checks": "independent literal marker/hashed-label Event order, original distinct-count stage/snapshot cuts and global requested head positions/counts; original posting-search bounds and typed Plain/FullSet/Snapshot proof-size equations checked on every query; old proofs are never rewritten against newer roots",
        "query_repetitions": 3, "cache_scope": "first measured access plus two warm repetitions after complete construction; no cache flush, no claim of cold cache or isolated memory bandwidth",
        "audit_scope": "three independent current-only sessions replay each raw record from empty, measured separately and executed serially in one pinned process; no copied/imported state; not three independent machines or a consensus deployment",
        "certification": "q=3, four roster keys, f=1, one source key; saved original endpoint certificates issued only when current; ML-DSA-44 source signing, each attestation including source check, real wire encoding/decoding and full four-signature authentication; fixed public test keys; cached query verification separate; old/new extension endpoints both authenticated",
        "retention": "only deduplicated prefixes 0,min(1,N),N//4,N//2,max(0,N-1),N are certified; E certificate wire bytes and five public keys explicit; does not certify every other historical boundary or measure whole object memory",
        "transcript_scope": "native typed transcript reconstruction and replay; transport serialization/network latency not measured for either backend",
        "source_proof_scope": "API proof generation and certified verification including input hashing; size is sibling-hash payload only, no invented full wire envelope",
        "randomness": "same deterministic public interval/attempt seed fixture as capacity stage; fixed fixture signing keys; no entropy or native delivery probability experiment",
        "not_validated": ["native fresh uniform hashing or QROM delivery", "concrete PQ security", "durable recovery", "network latency or system throughput", "cold cache", "query allocation peak", "novelty or SOTA"],
        "machine": {"platform": platform.platform(), "available_cpus": affinity, "pinned_cpu": cpu,
                    "cpu_model": sorted(set(re.findall(r"^model name\s*:\s*(.+)$", cpu_info, re.M))),
                    "governor": governor.read_text().strip() if governor.exists() else None, "load_before": os.getloadavg()},
        "build_environment": {k: env.get(k) for k in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_PROFILE_RELEASE_OPT_LEVEL", "CARGO_PROFILE_RELEASE_LTO", "CARGO_BUILD_TARGET"]},
        "pinned_evidence": [pinned[k][1] for k in ["c7676d3", "6c8c01a"]], "pinned_capacity_matches": 0,
        "pinned_persistent_query_matches": 0, "pinned_persistent_extension_matches": 0,
        "sources_sha256": fingerprints, "artifacts": str(raw_dir.relative_to(repo)), "records": [],
    }
    def save():
        value = json.dumps(evidence, indent=2) + "\n"
        (raw_dir / "summary.json").write_text(value)
        args.evidence.write_text(value)
    save()
    try:
        command = [str(toolchain / "cargo"), "build", "--release", "--offline", "--manifest-path", str(native / "Cargo.toml"),
                   "--target-dir", str(target), "--example", "capped_raw_latency_screen"]
        build = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        build_log = raw_dir / "build.log"; build_log.write_text(build.stdout)
        evidence.update(build_command=command, build_log=str(build_log.relative_to(repo)), build_log_sha256=sha(build_log))
        assert build.returncode == 0 and not re.search(r"^warning(?:\[|:)", build.stdout, re.M), build.stdout
        executable = target / "release/examples/capped_raw_latency_screen"
        evidence.update(executable_sha256=sha(executable), rustc=subprocess.check_output([str(toolchain / "rustc"), "-Vv"], text=True))
        forms = {name: 0 for name in ["anchor", "exclusion_leaf", "exclusion_empty", "exclusion_occupied", "earlier_siblings", "anchor_plain", "anchor_full", "recent_claim", "snapshot_empty", "snapshot_present", "snapshot_absent"]}
        repeat_reference = {}
        for phase, lengths, repeats in PHASES:
            for length_index, count in enumerate(lengths):
                oracles = {pattern: source_oracle(count, pattern) for pattern in PATTERNS}
                answers = {pattern: query_oracle(count, pattern, oracles[pattern][0]) for pattern in PATTERNS}
                geometry_oracles = {pattern: geometry(count, pattern, oracles[pattern][0]) for pattern in PATTERNS}
                for repetition in range(repeats):
                    for pattern_index, pattern in enumerate(PATTERNS):
                        order = BACKENDS if (repetition + length_index + pattern_index) % 2 == 0 else list(reversed(BACKENDS))
                        for backend in order:
                            command = [str(executable), backend, pattern, str(count)]
                            prefix = raw_dir / f"{phase}-{backend}-{pattern}-{count}-r{repetition}"
                            stdout, stderr = prefix.with_suffix(".jsonl"), prefix.with_suffix(".stderr")
                            run = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                 preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
                            stdout.write_text(run.stdout); stderr.write_text(run.stderr)
                            record = {"phase": phase, "repetition": repetition, "command": command, "exit_code": run.returncode,
                                      "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                                      "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)}
                            evidence["records"].append(record)
                            assert run.returncode == 0 and not run.stderr, (command, run.returncode, run.stderr)
                            rows = [json.loads(line) for line in run.stdout.splitlines()]
                            queries, extensions, certs = validate(rows, backend, pattern, count, *oracles[pattern], answers[pattern], capacities[backend, pattern, count], geometry_oracles[pattern])
                            evidence["pinned_capacity_matches"] += 1
                            record["rows"] = [r for r in rows if r["kind"] != "construction_samples"]
                            old = prior_queries.get((pattern, count)) if backend == "persistent" else None
                            if old is not None:
                                old_queries = {(r["prefix"], r["label"], r["mode"]): r for r in old if r["kind"] == "query"}
                                old_extensions = {(r["old"], r["new"]): r for r in old if r["kind"] == "extension"}
                                for key, r in queries.items():
                                    p = old_queries[key]
                                    for field in ["wire_sha256", "answer_sha256", "work"]:
                                        assert r[field] == p[field], (pattern, count, key, field)
                                    assert r["shape"]["wire_bytes"] == p["shape"]["wire_bytes"]
                                    evidence["pinned_persistent_query_matches"] += 1
                                for key, r in extensions.items():
                                    p = old_extensions[key]
                                    assert (r["wire_sha256"], r["wire_bytes"]) == (p["wire_sha256"], p["wire_bytes"])
                                    evidence["pinned_persistent_extension_matches"] += 1
                            stable = {"queries": {str(k): (r["wire_sha256"], r["answer_sha256"], r["shape"], r["work"]) for k, r in queries.items()},
                                      "extensions": {str(k): r["wire_sha256"] for k, r in extensions.items()},
                                      "roots": {n: (r["source_root"], r["index_root"]) for n, r in certs.items()}}
                            key = backend, pattern, count
                            if key in repeat_reference:
                                assert stable == repeat_reference[key]
                            else:
                                repeat_reference[key] = stable
                            if backend == "capped":
                                for r in queries.values():
                                    for name in forms:
                                        forms[name] += r["shape"][name]
                    save()
                    print(json.dumps({"phase": phase, "raw_records": count, "repetition": repetition,
                                      "processes": len(evidence["records"]), "passed": True}), flush=True)
        assert len(evidence["records"]) == 80 and all(forms[name] > 0 for name in ["anchor", "exclusion_empty", "exclusion_occupied", "recent_claim", "snapshot_empty", "snapshot_present", "snapshot_absent"])
        for name, digest in fingerprints.items():
            assert sha(repo / name) == digest, name
        evidence.update(passed=True, processes=80, capped_proof_form_counts=forms, load_after=os.getloadavg())
        save()
        print(json.dumps({"passed": True, "processes": 80, "forms": forms, "evidence": str(args.evidence)}), flush=True)
    except BaseException as error:
        evidence["failure"] = {"type": type(error).__name__, "message": str(error)}
        save()
        raise


if __name__ == "__main__":
    main()
