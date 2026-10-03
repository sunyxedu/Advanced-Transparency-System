#!/usr/bin/env python3
"""Check the snapshot capture/stage derivation before any protocol experiment.

Literal source scans, sorted lists and copied oracle maps are deliberately
outside the service model. No cryptographic proofs or latency are measured.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import itertools
import json
from dataclasses import asdict
from pathlib import Path

from snapshot_epochs import EpochSchedule, Frame, Head, OrderedCapture

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


class Checks:
    def __init__(self) -> None:
        self.streams = 0
        self.appends = 0
        self.frames = 0
        self.completed_snapshots = 0
        self.snapshot_rows = 0
        self.query_routes = 0
        self.old_query_routes = 0
        self.history_occurrences = 0
        self.frame_immutability_checks = 0
        self.failure_checks = 0


def catalog_branch_oracle(length: int, complete: bool) -> int:
    # Count completed binary intervals by literal widths, not popcount.
    branches, width = 0, 2
    while width <= length:
        branches += length // width
        width *= 2
    if complete and length:
        # Remaining forest pieces are counted by greedy subtraction.
        remaining, pieces = length, 0
        while remaining:
            take = 1
            while 2 * take <= remaining:
                take *= 2
            remaining -= take
            pieces += 1
        branches += pieces - 1
    return branches


def check_frame(model: EpochSchedule, frame: Frame, widths: dict[int, int], checks: Checks) -> None:
    base = model.snapshots[frame.base_snapshot]
    assert base.cut == frame.previous_start
    assert 0 <= base.cut <= frame.current_start <= frame.count < frame.next_boundary
    assert frame.next_boundary - frame.current_start == widths[frame.current_start]
    assert frame.current_start - base.cut <= max(1, frame.distinct)
    assert frame.count - frame.current_start < max(1, frame.distinct)
    assert frame.count - base.cut <= 2 * max(1, frame.distinct)
    assert len(base.rows) <= frame.distinct
    # Both delta endpoints are at or before this original checkpoint.
    assert frame.current_start <= frame.count and base.cut <= frame.count
    checks.frames += 1


def route_query(model: EpochSchedule, frame: Frame, source: list[tuple[int, Head]],
                key: int, checks: Checks, old: bool) -> None:
    # Independent source oracle; these scans are not a proposed query algorithm.
    all_values = [head for label, head in source[:frame.count] if label == key]
    expected = all_values[-1] if all_values else None
    answer = None
    pieces = []
    for start, end in ((frame.current_start, frame.count),
                       (frame.previous_start, frame.current_start)):
        values = [head for label, head in source[start:end] if label == key]
        if values:
            answer = values[-1]
            pieces.append(end - answer.position - 1)
            break
        pieces.append(end - start)
    else:
        snapshot = model.snapshots[frame.base_snapshot]
        # A literal sorted-row lookup stands in for an independently audited
        # Merkle catalog opening, which is NOT implemented by this diagnostic.
        lo, hi = 0, len(snapshot.rows)
        while lo < hi:
            mid = (lo + hi) // 2
            if snapshot.rows[mid][0] < key:
                lo = mid + 1
            else:
                hi = mid
        if lo < len(snapshot.rows) and snapshot.rows[lo][0] == key:
            answer = snapshot.rows[lo][1]
        pieces.append(len(snapshot.rows))
    assert answer == expected
    assert answer is None or answer.count == len(all_values)
    gap = frame.count - answer.position - 1 if answer else frame.count
    # Every local suffix and the base catalog, when used, has this bound.
    # Substitution into their separate proof bounds yields the claimed minimum.
    assert len(pieces) <= 3
    assert all(0 <= size <= min(gap, frame.distinct) for size in pieces)
    checks.query_routes += 1
    checks.old_query_routes += int(old)
    checks.history_occurrences += len(all_values)


def run_stream(keys: list[int], checks: Checks, exhaustive_queries: bool) -> dict:
    model = EpochSchedule()
    ids: dict[int, int] = {}
    ordered: list[int] = []
    heads: dict[int, Head] = {}
    # Oracle copies/sorting have no place in the claimed online service count.
    frozen_oracle: dict[int, tuple[tuple[int, Head], ...]] = {0: ()}
    widths = {0: 1}
    source: list[tuple[int, Head]] = []
    frames = [model.frame()]
    emitted_rows = 0
    expected_catalog_branches = 0
    started_rows = 0
    query_keys = sorted(set(keys))
    query_keys.extend([max(query_keys, default=0) + 1, max(query_keys, default=0) + 2])
    check_frame(model, frames[0], widths, checks)
    if exhaustive_queries:
        for key in query_keys:
            route_query(model, frames[0], source, key, checks, False)
    for position, key in enumerate(keys):
        previous = heads.get(key)
        head = Head(position, previous.count + 1 if previous else 1,
                    ((position + 1) * 0x9E3779B1 ^ key) & ((1 << 64) - 1))
        key_id = ids.get(key)
        predecessor = None
        if key_id is None:
            rank = bisect.bisect_left(ordered, key)
            predecessor = ids[ordered[rank - 1]] if rank else None
        before_snapshots = len(model.snapshots)
        before_stage = model.stage
        before_saves = model.capture.work.saves
        before_captures = model.capture.work.captures
        before_branches = model.capture.work.catalog_branches
        old_capture_limit = model.capture.limit
        frame = model.append(key, head, key_id, predecessor)
        if key_id is None:
            ids[key] = len(ids)
            ordered.insert(rank, key)
        heads[key] = head
        source.append((key, head))
        frames.append(frame)
        assert model.capture.work.saves - before_saves <= 1
        assert model.capture.work.captures - before_captures <= 1
        assert model.capture.work.catalog_branches - before_branches <= max(1, old_capture_limit).bit_length() - 1
        if len(model.snapshots) != before_snapshots:
            assert len(model.snapshots) == before_snapshots + 1
            snapshot = model.snapshots[-1]
            assert tuple(snapshot.rows) == frozen_oracle[snapshot.cut]
            emitted_rows += len(snapshot.rows)
            expected_catalog_branches += catalog_branch_oracle(len(snapshot.rows), True)
            checks.completed_snapshots += 1
            checks.snapshot_rows += len(snapshot.rows)
        if model.stage != before_stage:
            assert model.stage == before_stage + 1
            frozen_oracle[frame.count] = tuple(sorted(heads.items()))
            widths[frame.count] = max(1, len(heads))
            started_rows += len(heads)
        check_frame(model, frame, widths, checks)
        assert emitted_rows == model.completed_rows <= frame.count
        assert model.capture.work.captures == emitted_rows + len(model.capture.output) <= frame.count
        assert started_rows <= frame.count + frame.distinct
        assert model.capture.saved_live <= model.capture.limit - len(model.capture.output)
        assert model.capture.work.saves == model.capture.work.saved_consumed + model.capture.saved_live
        assert model.capture.work.peak_saved <= frame.distinct
        assert model.capture.work.catalog_leaves == model.capture.work.captures
        assert model.capture.work.catalog_branches == (expected_catalog_branches
               + catalog_branch_oracle(len(model.capture.output), False))
        if exhaustive_queries:
            # These full scans check accounting against actual live state.
            assert model.capture.saved_live == sum(row.saved is not None for row in model.capture.rows)
            for key_query in query_keys:
                route_query(model, frame, source, key_query, checks, False)
        checks.appends += 1
    # All original snapshot bodies survive later key/head/list mutations.
    for snapshot in model.snapshots:
        assert tuple(snapshot.rows) == frozen_oracle[snapshot.cut]
        checks.frame_immutability_checks += 1
    # Independently walk the final live order; capture must not damage it.
    at, current_rows = model.capture.first, []
    while at is not None:
        assert len(current_rows) < len(heads)
        row = model.capture.rows[at]
        current_rows.append((row.key, row.head))
        at = row.next_id
    assert current_rows == sorted(heads.items())
    if exhaustive_queries:
        sample_frames, sample_keys = frames, query_keys
    else:
        sample_indices = {0, len(keys), max(0, len(keys) - 1)}
        power = 1
        while power <= len(keys):
            sample_indices.update((power - 1, power, min(len(keys), power + 1)))
            power *= 2
        cuts = sorted(widths)
        for cut in cuts[-8:]:
            sample_indices.update((max(0, cut - 1), cut, min(len(keys), cut + 1)))
        sample_frames = [frames[i] for i in sorted(sample_indices)]
        sample_keys = sorted({*query_keys[:3], *query_keys[-3:], query_keys[len(query_keys) // 2]})
    for frame in sample_frames:
        for key in sample_keys:
            route_query(model, frame, source, key, checks, True)
    checks.streams += 1
    return {"events": len(keys), "distinct": len(heads), "stages_started": model.stage + 1,
            "completed_snapshots_including_genesis": len(model.snapshots),
            "completed_snapshot_rows": model.completed_rows,
            "pending_snapshot_limit": model.capture.limit,
            "pending_snapshot_captured": len(model.capture.output),
            "started_snapshot_rows": started_rows,
            "maximum_saved_per_append": model.maximum_saved_per_append,
            "maximum_captured_per_append": model.maximum_captured_per_append,
            "work": asdict(model.capture.work)}


def targeted_capture_checks(checks: Checks) -> dict:
    cap = OrderedCapture()
    # Pre-cut key order differs from stable ID order.
    ids = {}
    ids[40] = cap.insert(40, Head(0, 1, 40), None)
    ids[10] = cap.insert(10, Head(1, 1, 10), None)
    ids[70] = cap.insert(70, Head(2, 1, 70), ids[40])
    expected = [(10, Head(1, 1, 10)), (40, Head(0, 1, 40)), (70, Head(2, 1, 70))]
    assert cap.begin(3) is None
    # First change head, then the same row's successor, before visiting it.
    cap.replace(ids[40], 40, Head(3, 2, 401))
    saved = cap.rows[ids[40]].saved
    cap.insert(50, Head(4, 1, 50), ids[40])
    assert cap.rows[ids[40]].saved == saved and cap.work.saves == 1
    cap.insert(5, Head(5, 1, 5), None)  # Before frozen first.
    assert cap.advance_one() is None
    cap.insert(20, Head(6, 1, 20), ids[10])  # After already captured row.
    assert cap.work.saves == 1
    assert cap.advance_one() is None
    cap.replace(ids[70], 70, Head(7, 2, 701))
    snapshot = cap.advance_one()
    assert snapshot is not None and snapshot.rows == expected
    assert cap.saved_live == 0 and cap.work.saves == cap.work.saved_consumed == 2
    frozen_output_identity = id(snapshot.rows)
    assert cap.begin(8) is None
    # A pending generation cannot be replaced by another cut.
    try:
        cap.begin(9)
    except ValueError:
        checks.failure_checks += 1
    else:
        raise AssertionError("overlapping capture was admitted")
    for operation in (lambda: cap.insert(60, Head(8, 1, 60), ids[10]),
                      lambda: cap.insert(40, Head(8, 1, 40), ids[10]),
                      lambda: cap.replace(ids[40], 70, Head(8, 2, 70))):
        before = (cap.work.saves, cap.work.inserts, cap.work.updates, len(cap.rows))
        try:
            operation()
        except ValueError:
            checks.failure_checks += 1
        else:
            raise AssertionError("invalid caller coordinates were admitted")
        assert before == (cap.work.saves, cap.work.inserts, cap.work.updates, len(cap.rows))
    while cap.cursor is not None:
        cap.advance_one()
    assert id(snapshot.rows) == frozen_output_identity and snapshot.rows == expected
    # Two concrete failures of omitting first-write retention. These are model
    # invariants, not cryptographic forgery experiments.
    for mutate_head in (True, False):
        broken = OrderedCapture()
        left = broken.insert(10, Head(0, 1, 10), None)
        right = broken.insert(30, Head(1, 1, 30), left)
        broken.begin(2)
        if mutate_head:
            broken.replace(left, 10, Head(2, 2, 11))
        else:
            broken.insert(20, Head(2, 1, 20), left)
        broken.rows[left].saved = None  # Deliberately break the algorithm.
        broken.saved_live = 0
        try:
            while broken.cursor is not None:
                broken.advance_one()
        except ValueError:
            checks.failure_checks += 1
        else:
            raise AssertionError("missing frozen head/link escaped the invariant")
        assert right == 1
    return {"mixed_head_and_link_changes": 1, "insert_before_frozen_first": 1,
            "insert_after_captured_row": 1, "old_output_identity_preserved": 1,
            "invalid_caller_or_overlap_rejections": 4, "broken_retention_counterexamples": 2}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, default=HERE / "snapshot-epochs-evidence.json")
    args = parser.parse_args()
    checks = Checks()
    targeted = targeted_capture_checks(checks)
    for length in range(8):
        for keys in itertools.product((1, 4, 16, 64), repeat=length):
            run_stream(list(keys), checks, True)
    exhaustive = vars(checks).copy()
    screens = []
    for count in (0, 1, 2, 3, 37, 257, 4099, 65539):
        for pattern in ("fresh", "hot", "marker_fresh", "mixed_4096", "reverse_births"):
            if pattern == "fresh":
                keys = list(range(count))
            elif pattern == "hot":
                keys = [7] * count
            elif pattern == "marker_fresh":
                keys = [0 if i % 2 == 0 else i // 2 + 1 for i in range(count)]
            elif pattern == "mixed_4096":
                keys = [(i * 2053) % 4096 for i in range(count)]
            else:
                keys = [4095 - (i % 4096) for i in range(count)]
            screens.append({"pattern": pattern, **run_stream(keys, checks, False)})
    source_paths = [Path(__file__).resolve(), HERE / "snapshot_epochs.py"]
    evidence = {
        "schema": "ats-snapshot-epoch-geometry-v1",
        "scope": "ordered first-write capture, distinct-count schedule, original-prefix query decomposition",
        "limits": ["No authenticated snapshot/local-query protocol is implemented.",
                   "No native allocator, bounded native scheduler, signer, raw mapper, or timing is measured.",
                   "Caller key/predecessor lookup and literal oracle scans/copies/sorts are separate.",
                   "Global chain wrappers, stage sealing, and summable randomness budgets still need composition.",
                   "This diagnostic does not establish novelty or a SOTA improvement."],
        "exhaustive_alphabet": [1, 4, 16, 64], "exhaustive_maximum_length": 7,
        "exhaustive_totals_including_targeted": exhaustive,
        "all_totals": vars(checks), "targeted": targeted, "screens": screens,
        "source_fingerprints": [{"path": str(path.relative_to(ROOT)), "bytes": path.stat().st_size,
                                  "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                                 for path in source_paths],
    }
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"evidence": str(args.evidence), "totals": vars(checks)}, sort_keys=True))


if __name__ == "__main__":
    main()
