"""Cross-check compiled peak publication against authenticated Go records and independent Python logs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from time import monotonic_ns, process_time_ns

from ackermann_peak_log import Layout as Hierarchy, Log as HierarchicalLog
from banded_peak_log import Layout, Log, verify_batch, verify_link
from ct_cold_disclosure import TreeHash
from source_public_sample import load


class Meter(TreeHash):
    joins = 0

    @classmethod
    def join(cls, left, right):
        cls.joins += 1
        return TreeHash.join(left, right)


def timings(rows):
    wall = [r["WallNS"] / 1_000_000 for r in rows]
    cpu = [r["ThreadUS"] / 1_000 for r in rows]
    return dict(wall_ms=[min(wall), median(wall), max(wall)],
                thread_ms=[min(cpu), median(cpu), max(cpu)])


def check(corpus, verifier, native):
    encoded = corpus.read_bytes()
    start = monotonic_ns()
    sample = load(encoded, verifier)
    signed_verify_wall_ns = monotonic_ns() - start
    n = len(sample.rows)
    assert sample.base == 0 and native["originals"] == n
    raw_bytes = sum(map(len, sample.rows))
    assert native["raw_record_bytes"] == raw_bytes
    assert native["perfect_archive_digests"] == 2 * n - n.bit_count()
    assert native["all_head_digests"] == n

    rng = Random(713227)
    checkpoints = {n, max(1, n - 1)}
    checkpoints.update(2 ** k - d for k in range(1, n.bit_length()) for d in (0, 1))
    checkpoints.update(rng.randint(1, n) for _ in range(20))
    queries = [(size, tuple(sorted(rng.sample(range(size), k))))
               for size in sorted(checkpoints) for k in (1, 8, 128) if k <= size]
    reference = Layout()
    layouts = {"rfc": (Log, reference), "right": (Log, Layout.growing()),
               "left": (Log, Layout.growing(forward=True)), "b24": (HierarchicalLog, Hierarchy(24)),
               "b32": (HierarchicalLog, Hierarchy(32))}
    assert set(layouts) == set(native["profiles"])
    parsed = {}
    for name, (log_type, layout) in layouts.items():
        results = native["profiles"][name]
        log = log_type(layout, domain=Meter)
        stream = sha256()
        wanted = {}
        Meter.joins = 0
        for i, row in enumerate(sample.rows, 1):
            root = log.append(row)
            stream.update(root)
            if i in checkpoints:
                wanted[i] = root
        assert (stream.hexdigest(), wanted[n].hex(), Meter.joins) == (
            results["AllHeadsSHA256"], results["FinalRoot"], results["Hashes"])
        siblings = payload = verify_cpu = 0
        for size, ids in queries:
            proof = log.prove_batch(size, ids)
            records = tuple(sample.rows[i] for i in ids)
            siblings += len(proof)
            payload += sum(map(len, records))
            start = process_time_ns()
            verify_batch(layout, size, wanted[size], ids, records, proof)
            verify_cpu += process_time_ns() - start
        link_ct = 0
        for size in sorted(checkpoints):
            proof = log.link(size, n, new_layout=reference)
            verify_link(layout, size, wanted[size], reference, n, sample.tree.at(n).root, proof)
            link_ct += 1
        parsed[name] = {
            "all_head_sha256": stream.hexdigest(),
            "hashes": results["Hashes"],
            "publication": timings(results["Publication"]),
            "plan_wall_ms_mean": results["PlanBuilds"]["WallNS"] / results["PlanRepetitions"] / 1_000_000,
            "current_plan_cache_digest_slots": results["MaxCacheSlots"],
            "left_prefix_digest_slots": results["MaxPrefixSlots"],
            "common_peak_digest_slots": results["PeakSlots"],
            "eager_plan_metadata_nodes": results["PhasePlanNodes"],
            "eager_plan_height_slots": results["PhaseHeightSlots"],
            "actual_queries": len(queries),
            "sibling_digests": siblings,
            "queried_raw_bytes": payload,
            "python_verify_query_cpu_ms": verify_cpu / 1_000_000,
            "verified_links_to_original": link_ct,
        }
    return {
        "corpus_sha256": sha256(encoded).hexdigest(),
        "source_signature_prefix_verification_and_python_original_archive_wall_ms": signed_verify_wall_ns / 1_000_000,
        "source_signed_size": sample.signed_size,
        "source_checked_prefix": n,
        "prefix_root": sample.tree.at(n).root.hex(),
        "raw_record_bytes": raw_bytes,
        "common_perfect_archive_bytes": 32 * native["perfect_archive_digests"],
        "common_published_head_archive_bytes": 32 * n,
        "common_native_prehash_input_bytes": 32 * n,
        "leaf_hashing": timings(native["leaf_hashing"]),
        "native_compiler": native["runtime"],
        "native_rounds": native["rounds"],
        "profiles": parsed,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("verifier", type=Path, help="existing sum.golang.org note and prefix verifier")
    parser.add_argument("native", type=Path, help="output JSON from peak_publication_bench/main.go")
    args = parser.parse_args()
    print(json.dumps(check(args.corpus, args.verifier, json.loads(args.native.read_bytes())), sort_keys=True))
