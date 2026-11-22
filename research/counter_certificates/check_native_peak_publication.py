"""Cross-check compiled peak publication against authenticated Go records and independent Python logs."""

import argparse
from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from time import monotonic_ns, process_time_ns

from ackermann_peak_log import Layout as Hierarchy, Log as HierarchicalLog
from banded_peak_log import Layout, Log, verify_batch, verify_link
from binary_batch_cost import peak_batch_witness
from ct_cold_disclosure import TreeHash
from optimal_peak_phase import BoundedLayout, OptimalLayout, compile_phase
from source_public_sample import load


class Meter(TreeHash):
    joins = 0

    @classmethod
    def join(cls, left, right):
        cls.joins += 1
        return TreeHash.join(left, right)


@dataclass(frozen=True)
class PredeterminedCutoff(BoundedLayout):
    """The terminal partial phase is optimized knowing the originally declared endpoint."""
    last: int

    @lru_cache(maxsize=8)
    def schedule(self, width):
        cutoff = self.last if width == self.last.bit_length() else None
        return compile_phase(width, self.rank, through=cutoff)


@lru_cache(maxsize=16)
def midpoint_calendar_lower(last, rank):
    """A lower bound even when the rank restriction covers only heads actually issued."""
    width = last.bit_length()
    if width < 2 or last != 3 << (width - 2):
        return None
    complete = sum(compile_phase(h, rank).price for h in range(1, width))
    # Before the endpoint every subset of the lower width-2 slots occurs below a
    # single top anchor. The previously absent second-highest slot is then paired
    # with that anchor exactly once, when all the lower slots are empty.
    partial = compile_phase(width - 1, rank).price + 1
    return last - last.bit_count() + complete + partial


def worst_batch(layout, last):
    # In a fixed phase adding peak slots preserves existing left turns after unary
    # contraction. Only inclusion-maximal bitmasks under the last size are needed.
    width = last.bit_length()
    candidates = {(1 << h) - 1 for h in range(1, width)}
    candidates.add(last)
    for b in range(width - 1):
        if last & (1 << b):
            candidates.add((last >> (b + 1) << (b + 1)) + (1 << b) - 1)
    witnesses = [(peak_batch_witness(layout.tree(n)), n) for n in sorted(candidates)]
    witness, head = max(witnesses, key=lambda pair: pair[0].extra)
    return dict(extra=witness.extra, head=head, batch=witness.batch,
                original_optimum=witness.optimal_internal, worst_internal=witness.worst_internal)


def timings(rows):
    wall = [r["WallNS"] / 1_000_000 for r in rows]
    cpu = [r["ThreadUS"] / 1_000 for r in rows]
    return dict(wall_ms=[min(wall), median(wall), max(wall)],
                thread_ms=[min(cpu), median(cpu), max(cpu)])


def pool(reports):
    """Pool raw timings only after checking that every run used identical inputs, shapes and outputs."""
    combined = deepcopy(reports[0])
    for report in reports[1:]:
        for key in ("originals", "raw_record_bytes", "perfect_archive_digests", "all_head_digests",
                    "runtime", "worker_threads"):
            assert combined[key] == report[key]
        assert combined["profiles"].keys() == report["profiles"].keys()
        assert len(report["leaf_hashing"]) == report["rounds"]
        combined["rounds"] += report["rounds"]
        combined["leaf_hashing"].extend(report["leaf_hashing"])
        for name, actual in report["profiles"].items():
            merged = combined["profiles"][name]
            assert len(actual["Publication"]) == report["rounds"]
            assert merged.keys() == actual.keys()
            assert all(merged[k] == actual[k] for k in merged
                       if k not in ("Publication", "PlanBuilds", "PlanRepetitions"))
            merged["Publication"].extend(actual["Publication"])
            merged["PlanRepetitions"] += actual["PlanRepetitions"]
            for k in merged["PlanBuilds"]:
                merged["PlanBuilds"][k] += actual["PlanBuilds"][k]
    return combined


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
    if "phase2" in native["profiles"]:
        layouts["left_archive"] = (Log, Layout.growing(forward=True))
        layouts["peak_left"] = (Log, Layout(tuple(range(64)), forward=True))
        for rank in (2, 3, 4):
            layouts[f"phase{rank}"] = (HierarchicalLog, BoundedLayout(rank))
            if "cutoff2" in native["profiles"]:
                layouts[f"cutoff{rank}"] = (HierarchicalLog, PredeterminedCutoff(rank, n))
        adaptive = OptimalLayout()
        matches = all(adaptive.schedule(h).bands == layouts["phase3"][1].schedule(h).bands
                      for h in range(1, n.bit_length() + 1))
    else:
        matches = None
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
        # The Go compiler keeps one native (uint64 price, int split) cell per
        # rectangle entry at each rank while choosing the current public topology.
        optimizer_cells = ((int(name[-1]) + 1) * (n.bit_length() + 1) ** 2
                           if name.startswith(("phase", "cutoff")) else 0)
        lower = midpoint_calendar_lower(n, int(name[-1])) if optimizer_cells else None
        if lower is not None:
            assert lower <= results["Hashes"]
        parsed[name] = {
            "actual_calendar_phase_tree_hash_lower": lower,
            "maximum_native_transient_optimizer_cells": optimizer_cells,
            "all_head_sha256": stream.hexdigest(),
            "hashes": results["Hashes"],
            "worst_historical_batch": worst_batch(layout, n),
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
        "paired_wall_ratios": {
            f"{candidate}/{control}": median(
                a["WallNS"] / b["WallNS"] for a, b in zip(native["profiles"][candidate]["Publication"],
                                                          native["profiles"][control]["Publication"], strict=True))
            for candidate, control in (("phase2", "right"), ("phase3", "left_archive"))
            if candidate in native["profiles"]
        },
        "default_optimal_layout_matches_phase3_at_every_sample_width": matches,
        "profiles": parsed,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    parser.add_argument("verifier", type=Path, help="existing sum.golang.org note and prefix verifier")
    parser.add_argument("native", type=Path, nargs="+", help="replicate JSON outputs from peak_publication_bench/main.go")
    args = parser.parse_args()
    native = pool([json.loads(path.read_bytes()) for path in args.native])
    print(json.dumps(check(args.corpus, args.verifier, native), sort_keys=True))
