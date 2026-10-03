"""Matched SetChain/Persistent raw allocation and operation screen; no timing claim."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from check_raw_capacity import expected_source
from check_raw_queries import source_oracle

BACKENDS = ["persistent", "set_chain"]
PATTERNS = ["fresh", "hot", "mixed4096", "fanout"]
LENGTHS = [0, 1, 2, 37, 193, 225, 257, 4099, 49153, 57345, 65539]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def total_bytes(value):
    return sum(map(total_bytes, value.values())) if isinstance(value, dict) else value


def validate(row, count, pattern, backend, expected, root):
    c, p, a = row["common"], row["producer"], row["audit"]
    transcript, allocation = row["transcript"], row["allocation"]
    raw_bytes, labels, events, distinct = expected
    assert (row["backend"], row["pattern"], c["raw_records"]) == (backend, pattern, count)
    assert (c["raw_bytes"], c["mapper_output_labels"], c["mapped_events"]) == (raw_bytes, labels, events)
    assert c["label_bytes"] == 8 * labels
    assert c["label_hash_bytes_per_participant"] == labels * (len(b"ats-raw/key/v1\0") + 48)
    assert c["event_hash_bytes_per_participant"] == events * (len(b"ats-raw/event/v1\0") + 113)
    assert c["source_leaf_hash_bytes_per_participant"] == 2 * (raw_bytes + count)
    assert c["source_parent_hashes_per_participant"] == count - count.bit_count()
    assert c["source_root_fold_hashes_per_participant"] == sum(n.bit_count() - 1 for n in range(1, count + 1))
    assert c["current_source_levels_visited"] == sum(n.bit_length() for n in range(1, count + 1))
    assert (events, bytes(row["source_root"]).hex()) == root
    common = (9 if backend == "persistent" else 6) + 2 * count + labels + events + c["source_parent_hashes_per_participant"] + c["source_root_fold_hashes_per_participant"]
    assert p["total_hash_calls_excluding_seed_and_transcript"] == common + p["append_index_hashes"]
    assert a["total_hash_calls_excluding_transcript"] == common + a["append_index_hashes"]
    assert allocation["requested_live_bytes"] == p["capacity_bytes"] + a["capacity_bytes"]
    assert allocation["combined_construction_peak_requested_bytes"] >= allocation["requested_live_bytes"]
    assert p["capacity_bytes"] == total_bytes(row["producer_memory"])
    assert a["capacity_bytes"] == total_bytes(row["audit_memory"]["components"])
    assert row["producer_memory"]["common"]["record_payloads"] == raw_bytes
    assert row["capacity_matches_allocator"] and row["each_drop_matches_capacity"] and row["drop_restores_live_bytes"]
    assert row["retained_certificates"] == 0
    ac = row["audit_memory"]["counts"]
    assert (ac["source_levels"], ac["source_peaks"]) == (count.bit_length(), count.bit_count())
    levels = count.bit_length()
    capacity = 0 if levels == 0 else max(4, 1 << (levels - 1).bit_length())
    assert row["audit_memory"]["components"]["source_frontier"] == capacity * 33
    assert transcript["fixture_seed_hash_calls"] == transcript["seed_requests"]
    assert transcript["accepted_seed_reads"] <= transcript["seed_requests"]
    assert p["interval_steps"] <= p["interval_service_bound"] and a["interval_steps"] <= a["interval_service_bound"]
    prefixes = {0, count // 2, count}
    query_labels = {0, count // 2, max(0, count - 1), 4095, 4096, 2**64 - 1}
    assert row["checks"] == {"historical_history_latest_pairs": len(prefixes) * len(query_labels),
                             "suffix_predicates": 4 * len(prefixes) * len(query_labels), "extensions": len(prefixes)}
    if backend == "persistent":
        assert ac["leaf_nodes"] == distinct and ac["branch_nodes"] == max(0, distinct - 1)
        assert p["append_index_hashes"] == a["append_index_hashes"] == 8 * events + distinct + p["copied_branches"] - events.bit_count()
        assert p["copied_branches"] == a["rehashed_branches"]
        assert p["interval_steps"] == a["interval_steps"] == p["active_control_visits"] == a["active_control_visits"] == 0
        assert transcript == {"checkpoint_rehashes": events - count, "height_visits": 0,
                              "seed_requests": 0, "accepted_seed_reads": 0, "disclosures": 0, "fixture_seed_hash_calls": 0}
    else:
        hsum = sum(t.bit_length() for t in range(1, events + 1))
        assert p["interval_service_bound"] == events * (128 * 128 + 256) + 1460 * hsum
        assert a["interval_service_bound"] == 196 * hsum
        assert a["run_allocations"] == events
        assert p["copied_branches"] == a["rehashed_branches"] == 0
        assert transcript["checkpoint_rehashes"] == transcript["height_visits"] == 0
        pp, ap = row["set_chain_producer"], row["set_chain_audit"]
        for native, out, checks in [(pp, p, 3), (ap, a, 2)]:
            assert native["prepare_steps"] + native["finalize_steps"] == out["interval_steps"]
            assert native["prepare_visits"] + native["finalize_visits"] == out["active_control_visits"]
            assert native["release_checks"] + native["phase_checks"] + native["disclosure_checks"] == checks * events
            assert native["hashes"] == 2 + out["append_index_hashes"]
            assert native["control_appends"] == native["events"] == events
            assert native["peak_queue_len"] <= 4
            assert native["head_branches"] <= 256 * events and native["directory_branches"] <= 512 * events
            assert native["disclosed"] == transcript["accepted_seed_reads"]
        assert pp["seed_requests"] == transcript["seed_requests"]
        assert pp["trial_attempts"] == pp["seed_requests"]
        assert ap["seed_requests"] <= transcript["accepted_seed_reads"]
        assert ac["heads"] == distinct
        expected_heights = int(events > 0)
        for h in range(1, events.bit_length()):
            mass = 1 << h
            first = 4 if h == 1 else 7 * mass // 4 + 1
            if first <= events:
                expected_heights = h + 1
        assert ac["heights"] == expected_heights and ac["pending_jobs"] <= ac["heights"]
        assert ac["queued_runs"] <= 4 * ac["heights"] and ac["recent_roots"] <= 4 * ac["root_heights"]
        row_bound = sum(min(distinct, 1 << h) for h in range(ac["heights"]))
        assert ac["live_entries"] <= 4 * row_bound and ac["entry_capacity"] <= 8 * row_bound


def main():
    here = Path(__file__).resolve().parent
    repo, native = here.parents[1], here / "native"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    correctness_path = native / "test-evidence.json"
    correctness = json.loads(correctness_path.read_text())
    assert correctness["exit_code"] == 0 and correctness["test_runs"][0]["passed"] >= 239
    for field, base in [("sources_sha256", native), ("compiled_example_sources_sha256", native), ("local_dependency_sources_sha256", repo)]:
        for name, digest in correctness[field].items():
            assert sha(base / name) == digest, name
    assert sha(repo / correctness["raw_log"]) == correctness["raw_sha256"]
    pinned = "450cb5c"
    prior_path = here / "perfect-raw-capacity-evidence.json"
    prior_bytes = subprocess.check_output(["git", "show", f"{pinned}:{prior_path.relative_to(repo)}"], cwd=repo)
    assert prior_path.read_bytes() == prior_bytes
    prior = json.loads(prior_bytes)
    assert prior["passed"]
    for name, digest in prior["sources_sha256"].items():
        assert hashlib.sha256(subprocess.check_output(["git", "show", f"{pinned}:{name}"], cwd=repo)).hexdigest() == digest, name
    prior_rows = {(r["result"]["pattern"], r["result"]["common"]["raw_records"]): r["result"]
                  for r in prior["records"] if r["result"]["backend"] == "persistent"}
    binary = repo / "tmp/research-toolchain/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
    env = os.environ.copy()
    env.update(CARGO_HOME=str(repo / "tmp/research-toolchain/cargo"), RUSTC=str(binary / "rustc"), RUSTDOC=str(binary / "rustdoc"))
    target = repo / "tmp/counter-certificate-2026-10-01/native-target"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    raw_dir = repo / "tmp/set-chain-raw-capacity-2026-10-03" / stamp
    raw_dir.mkdir(parents=True, exist_ok=False)
    sources = [Path(__file__), native / "examples/set_chain_raw_capacity_screen.rs", here / "check_raw_capacity.py", here / "check_raw_queries.py", correctness_path,
               *[native / p for p in correctness["sources_sha256"]],
               *[native / p for p in correctness["compiled_example_sources_sha256"]],
               *[repo / p for p in correctness["local_dependency_sources_sha256"]]]
    fingerprints = {str(p.relative_to(repo)): sha(p) for p in sources}
    evidence = {
        "kind": "set-chain-persistent-raw-requested-capacity-and-work", "passed": False,
        "profiles": BACKENDS, "patterns": PATTERNS, "lengths": LENGTHS, "expected_processes": 88,
        "theory": {"producer_per_event_service": "128*s+1460*bit_length(L)+256; deterministic limit, conditional delivery",
                   "audit_per_event_service": "196*bit_length(L)",
                   "record_cost": "one marker plus each distinct mapped label; raw bytes, mapper, emitted duplicate labels, sorting, source and signatures separate",
                   "space_tradeoff": "SetChain uses packed sets and implicit source representatives with linear original fold objects but has a generally larger current-auditor live-run bound than Persistent; no dominance claim"},
        "accounting": "one complete producer and one independent current-only raw auditor; System allocator requested live/peak bytes and successful alloc/realloc calls; diagnostic component sum, each role drop and return to initial live value checked",
        "peak_scope": "combined two-role construction including current raw input/transcript and simultaneous jobs; not per-role RSS, allocator overhead, stack or allocator-internal realloc transients; queries occur after snapshot",
        "work_scope": "actual partial/complete index hashes and interval steps, separate producer helpers/discarded trials and auditor work, raw/source/label hashes and bytes, mapping comparisons, copied branches, transcripts, public fixture seed hashes; service allowances and directory-search bounds are not executed work or elapsed time",
        "directory_bound_scope": "actual source/head and directory/key comparisons are separately reported for both roles; native fixed digests bound each compressed radix descent by 256 visits, not a general worst-case log(D) theorem",
        "certificate_scope": "no certificate/key/policy object retained in measured data state; E old q=3 certificate wire encodings add 10034*E bytes for Persistent or 10036*E for SetChain, plus in-memory framing/policy/keys; zero retained certificates does not authenticate all old endpoints",
        "history_wrapper_limit": "ordinary checkpoint-history wrapper is a possible shared comparison improvement, not implemented here; per-endpoint signatures are not an inherent SOTA lower bound",
        "randomness": "s=128 is an ideal-model delivery-tail parameter, not 128-bit native PQ security; deterministic SHA-derived interval/attempt seeds are charged public fixtures, not uniform sampling or a probability experiment",
        "not_validated": ["execution time or throughput", "serialized query sizes", "isolated role peaks", "RSS/allocator metadata", "durable restart/rollback", "native independent uniform hashes", "concrete quantum parameters", "novelty or SOTA"],
        "pinned_persistent_commit": subprocess.check_output(["git", "rev-parse", pinned], cwd=repo, text=True).strip(),
        "pinned_persistent_evidence": str(prior_path.relative_to(repo)), "pinned_persistent_evidence_sha256": sha(prior_path),
        "pinned_persistent_matches": 0, "records": [], "sources_sha256": fingerprints,
        "artifacts": str(raw_dir.relative_to(repo)),
    }
    def save():
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    save()
    try:
        build = [str(binary / "cargo"), "build", "--release", "--offline", "--manifest-path", str(native / "Cargo.toml"),
                 "--target-dir", str(target), "--example", "set_chain_raw_capacity_screen"]
        result = subprocess.run(build, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        build_log = raw_dir / "build.log"; build_log.write_text(result.stdout)
        evidence.update(build_command=build, build_log=str(build_log.relative_to(repo)), build_log_sha256=sha(build_log))
        assert result.returncode == 0 and not re.search(r"^warning(?:\[|:)", result.stdout, re.M), result.stdout
        executable = target / "release/examples/set_chain_raw_capacity_screen"
        evidence.update(executable_sha256=sha(executable), rustc=subprocess.check_output([str(binary / "rustc"), "-Vv"], text=True))
        for count in LENGTHS:
            for pattern in PATTERNS:
                expected = expected_source(count, pattern)
                _, roots = source_oracle(count, pattern)
                common = None
                for backend in BACKENDS:
                    command = [str(executable), backend, pattern, str(count)]
                    prefix = raw_dir / f"{backend}-{pattern}-{count}"
                    stdout, stderr = prefix.with_suffix(".json"), prefix.with_suffix(".stderr")
                    result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    stdout.write_text(result.stdout); stderr.write_text(result.stderr)
                    record = {"command": command, "exit_code": result.returncode,
                              "stdout": str(stdout.relative_to(repo)), "stdout_sha256": sha(stdout),
                              "stderr": str(stderr.relative_to(repo)), "stderr_sha256": sha(stderr)}
                    evidence["records"].append(record)
                    assert result.returncode == 0 and not result.stderr, (command, result.returncode, result.stderr)
                    row = json.loads(result.stdout); record["result"] = row
                    validate(row, count, pattern, backend, expected, roots[count])
                    if common is None:
                        common = row["common"]
                    else:
                        assert row["common"] == common
                    if backend == "persistent" and (pattern, count) in prior_rows:
                        old = prior_rows[pattern, count]
                        for section, field in [("producer", "capacity_bytes"), ("audit", "capacity_bytes"),
                            ("producer", "append_index_hashes"), ("audit", "append_index_hashes"), ("producer", "copied_branches")]:
                            assert row[section][field] == old[section][field], (pattern, count, section, field)
                        assert row["source_root"] == old["source_root"] and row["index_root"] == old["index_root"]
                        evidence["pinned_persistent_matches"] += 1
                save()
            print(json.dumps({"validated_through_raw_length": count, "processes": len(evidence["records"])}), flush=True)
        assert len(evidence["records"]) == 88
        for name, digest in fingerprints.items():
            assert sha(repo / name) == digest, name
        evidence.update(passed=True, processes=len(evidence["records"]))
        save()
        print(json.dumps({"passed": True, "processes": 88, "evidence": str(args.evidence)}), flush=True)
    except BaseException as error:
        evidence["failure"] = {"type": type(error).__name__, "message": str(error)}
        save()
        raise


if __name__ == "__main__":
    main()
