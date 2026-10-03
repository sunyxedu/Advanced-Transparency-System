#!/usr/bin/env python3
"""Exact geometry/lookup diagnostic for a proposed capped global source tree.

Literal copied snapshots, full-prefix reductions and source scans are oracles,
not proposed online implementations. No hashes, native scheduler or performance
measurement appear here. FullSet/Plain names denote a proposed typed protocol.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import itertools
import json
from dataclasses import asdict, dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


@dataclass(frozen=True, order=True)
class Interval:
    start: int
    mass: int

    @property
    def end(self) -> int:
        return self.start + self.mass

    @property
    def ready(self) -> int:
        return self.end if self.mass == 1 else self.end + self.mass

    def children(self) -> tuple[Interval, Interval]:
        assert self.mass > 1
        half = self.mass // 2
        return Interval(self.start, half), Interval(self.start + half, half)


def ready_range(start: int, end: int, count: int) -> tuple[Interval, ...]:
    assert 0 <= start <= end <= count
    result = []
    while start < end:
        mass = 1 << ((end - start).bit_length() - 1)
        if start:
            mass = min(mass, start & -start)
        if mass > 1 and mass > (count - start) // 2:
            mass //= 2
        interval = Interval(start, mass)
        assert interval.ready <= count
        result.append(interval)
        start += mass
    return tuple(result)


def literal_cover(start: int, end: int, count: int) -> tuple[Interval, ...]:
    # Independent leaf-by-leaf reduction; no greedy/bit-length/anchor helper.
    stack: list[Interval] = []
    for position in range(start, end):
        stack.append(Interval(position, 1))
        while len(stack) >= 2:
            left, right = stack[-2:]
            mass = left.mass + right.mass
            if (left.mass != right.mass or left.end != right.start
                    or left.start % mass or left.start + 2 * mass > count):
                break
            stack[-2:] = [Interval(left.start, mass)]
    return tuple(stack)


def anchor(count: int, position: int) -> Interval:
    assert 0 <= position < count
    current = Interval(position, 1)
    while True:
        mass = current.mass * 2
        parent = Interval(position // mass * mass, mass)
        if parent.ready > count:
            return current
        current = parent


def clipped_count(positions: list[int], cut: int, count: int, old_count: int) -> tuple[int, int]:
    """Return the original-prefix occurrence count, counting search comparisons.

    The snapshot and posting order must already have canonical source semantics.
    Constant boundary checks detect a missing/inconsistent retained prefix; they
    do not certify arbitrary posting lists or belong to the binary-search count.
    """
    if not 0 <= old_count <= cut <= count or len(positions) < old_count:
        raise ValueError("invalid snapshot count or missing retained postings")
    if old_count and positions[old_count - 1] >= cut:
        raise ValueError("snapshot count extends beyond its cut")
    if old_count < len(positions) and positions[old_count] < cut:
        raise ValueError("snapshot count omits a pre-cut occurrence")
    width = count - cut
    lo, hi = old_count, min(old_count + width, len(positions))
    assert hi <= count
    available = hi - lo
    comparisons = 0
    while lo < hi:
        mid = (lo + hi) // 2
        comparisons += 1
        if positions[mid] < count:
            lo = mid + 1
        else:
            hi = mid
    assert comparisons <= available.bit_length() <= width.bit_length()
    return lo, comparisons


@dataclass(frozen=True)
class Frame:
    count: int
    distinct: int
    cut: int
    current: int
    next_cut: int


@dataclass(frozen=True)
class Route:
    mode: str
    latest: int | None
    occurrences: int
    boundary: int | None
    snapshot_cut: int | None
    anchor: Interval | None
    # Bottom-up parent and direction: True means the current child is left.
    path: tuple[tuple[Interval, bool, bool], ...]
    exclusions: tuple[Interval, ...]


@dataclass
class Checks:
    streams: int = 0
    appends: int = 0
    closed_nonleaves: int = 0
    full_nonleaves: int = 0
    plain_nonleaves: int = 0
    frames: int = 0
    window_intervals: int = 0
    routes: int = 0
    retained_routes: int = 0
    exclusions: int = 0
    exclusion_descendants: int = 0
    plain_anchor_steps: int = 0
    recent_routes_with_plain_ancestor: int = 0
    snapshot_routes_with_plain_ancestor: int = 0
    snapshot_routes_with_different_boundary_key: int = 0
    posting_comparisons: int = 0
    maximum_posting_comparisons: int = 0
    live_mass_frames: int = 0
    failure_checks: int = 0


class Model:
    def __init__(self, checks: Checks) -> None:
        self.checks = checks
        self.keys: list[int] = []
        self.distinct = [0]
        self.positions: dict[int, list[int]] = {}
        self.heads: dict[int, tuple[int, int]] = {}
        self.full: dict[Interval, bool] = {}
        # Deliberately copied oracle tables, not a bounded capture algorithm.
        self.snapshots: dict[int, dict[int, tuple[int, int]]] = {0: {}}
        self.current = self.cut = 0
        self.next_cut = 1
        self.pending: dict[int, tuple[int, int]] = {}
        self.descendants_checked: set[Interval] = set()
        self.peak_live_mass = 0
        self.peak_live_ratio = (0, 1)

    def frame(self) -> Frame:
        return Frame(len(self.keys), self.distinct[-1], self.cut, self.current, self.next_cut)

    def append(self, key: int) -> None:
        position = len(self.keys)
        self.keys.append(key)
        posts = self.positions.setdefault(key, [])
        posts.append(position)
        self.heads[key] = (position, len(posts))
        count = position + 1
        self.distinct.append(len(self.heads))
        assert count - self.distinct[-1] >= position - self.distinct[-2]
        self.full[Interval(position, 1)] = True
        mass = 2
        while count % mass == 0:
            node = Interval(count - mass, mass)
            children_full = all(self.full[child] for child in node.children())
            direct = mass <= self.distinct[count]
            inherited = direct and children_full
            assert direct == inherited == (node.start >= count - self.distinct[count])
            self.full[node] = direct
            self.checks.closed_nonleaves += 1
            self.checks.full_nonleaves += direct
            self.checks.plain_nonleaves += not direct
            mass *= 2
        if count == self.next_cut:
            self.cut = self.current
            self.snapshots[self.cut] = self.pending
            self.current = count
            self.next_cut = count + len(self.heads)
            self.pending = self.heads.copy()
        self.checks.appends += 1

    def check_full_descendants(self, interval: Interval) -> None:
        if interval in self.descendants_checked:
            return
        assert self.full[interval]
        self.descendants_checked.add(interval)
        self.checks.exclusion_descendants += 1
        if interval.mass > 1:
            for child in interval.children():
                self.check_full_descendants(child)

    def check_frame(self, frame: Frame) -> tuple[Interval, ...]:
        t, s, b = frame.count, frame.cut, frame.current
        assert 0 <= s <= b <= t < frame.next_cut
        assert frame.next_cut == b + max(1, self.distinct[b])
        if s:
            d, a = self.distinct[s], self.distinct[b]
            assert b == s + d and d <= a <= 2 * d
            assert d <= t - s < d + a <= 3 * d
        else:
            assert t <= 1
        cover = literal_cover(0, t, t)
        assert ready_range(0, t, t) == cover
        assert ready_range(s, t, t) == literal_cover(s, t, t)
        # Check EVERY ready dyadic interval in the window, not only its cover.
        mass = 2
        while mass <= (t - s) // 2:
            for start in range(((s + mass - 1) // mass) * mass, t - 2 * mass + 1, mass):
                node = Interval(start, mass)
                assert node.ready <= t and start >= s
                assert mass <= self.distinct[node.end] and self.full[node]
                self.check_full_descendants(node)
                self.checks.window_intervals += 1
            mass *= 2
        self.checks.frames += 1
        return cover

    def check_live_mass(self, frame: Frame) -> None:
        # After-tick geometry envelope. No graph/allocator multiplier is assumed.
        # Full jobs prepare from e+m/2+1 through e+m; child runs transfer at
        # parent preparation even when that parent is Plain. The new native
        # controller must implement this consumption policy before using it.
        t, jobs, runs = frame.count, {}, {}
        total = 0
        for node, full in self.full.items():
            if not full:
                continue
            e, m = node.end, node.mass
            prepare = e + (1 if m == 2 else m // 2 + 1)
            if m > 1 and prepare <= t < node.ready:
                jobs[m] = jobs.get(m, 0) + 1
                total += m
                assert m <= frame.distinct
            parent_mass = 2 * m
            parent_end = node.start // parent_mass * parent_mass + parent_mass
            consume = parent_end + (1 if parent_mass == 2 else parent_mass // 2 + 1)
            if node.ready <= t < consume:
                runs[m] = runs.get(m, 0) + 1
                total += m
                assert m <= max(1, frame.distinct)
        assert all(n <= 1 for n in jobs.values())
        assert all(n <= 2 for n in runs.values())
        assert total <= 6 * frame.distinct
        self.peak_live_mass = max(self.peak_live_mass, total)
        num, den = self.peak_live_ratio
        if frame.distinct and total * den > num * frame.distinct:
            self.peak_live_ratio = total, frame.distinct
        self.checks.live_mass_frames += 1

    def query(self, frame: Frame, key: int, cover: tuple[Interval, ...], old: bool) -> Route:
        t, s = frame.count, frame.cut
        snapshot_head = self.snapshots[s].get(key)
        old_count = snapshot_head[1] if snapshot_head else 0
        positions = self.positions.get(key, [])
        count, comparisons = clipped_count(positions, s, t, old_count)
        # Unrestricted oracle search is separate from the clipped algorithm.
        expected_count = bisect.bisect_left(positions, t)
        assert count == expected_count
        latest = positions[count - 1] if count else None
        gap = t - latest - 1 if latest is not None else t
        recent = latest is not None and latest >= s
        if recent:
            boundary, mode = latest, "recent"
            assert gap < t - s <= 3 * max(1, frame.distinct)
        else:
            boundary, mode = (s - 1 if s else None), "snapshot"
            assert latest == (snapshot_head[0] if snapshot_head else None)
            assert self.distinct[s] <= gap and t - s <= gap
            assert t - s < 3 * self.distinct[s] if s else t <= 1
        path, exclusions = [], []
        root = anchor(t, boundary) if boundary is not None else None
        if root:
            assert root in cover
            current = Interval(boundary, 1)
            while current != root:
                mass = current.mass * 2
                parent = Interval(current.start // mass * mass, mass)
                left, right = parent.children()
                is_left = current == left
                path.append((parent, self.full[parent], is_left))
                if is_left:
                    exclusions.append(right)
                current = parent
        later = ready_range(root.end if root else 0, t, t)
        exclusions.extend(later)
        cursor = boundary + 1 if boundary is not None else 0
        for node in sorted(exclusions):
            assert node.start == cursor and node.ready <= t
            assert node.start >= s and node.end <= t
            self.check_full_descendants(node)
            # An absence check against the source oracle, including when the
            # arbitrary boundary leaf's key is different from the query key.
            at = bisect.bisect_left(positions, node.start)
            assert at == len(positions) or positions[at] >= node.end
            cursor = node.end
        assert cursor == t
        age = t - boundary - 1 if boundary is not None else t
        levels = (age + 1).bit_length()
        assert len(path) < levels
        assert len(later) <= 3 * levels
        # One O(height+1) slot/owner opening per exclusion; fixed hash/address
        # widths and coefficient costs are outside this geometry count.
        units = len(path) + sum(node.mass.bit_length() for node in exclusions)
        assert units <= 4 * levels * levels
        plain = sum(not full for _, full, _ in path)
        self.checks.plain_anchor_steps += plain
        self.checks.recent_routes_with_plain_ancestor += int(recent and plain > 0)
        self.checks.snapshot_routes_with_plain_ancestor += int(not recent and plain > 0)
        self.checks.snapshot_routes_with_different_boundary_key += int(
            not recent and boundary is not None and self.keys[boundary] != key)
        self.checks.routes += 1
        self.checks.retained_routes += int(old)
        self.checks.exclusions += len(exclusions)
        self.checks.posting_comparisons += comparisons
        self.checks.maximum_posting_comparisons = max(self.checks.maximum_posting_comparisons, comparisons)
        return Route(mode, latest, count, boundary, None if recent else s, root, tuple(path), tuple(exclusions))


def sample_counts(keys: list[int]) -> set[int]:
    result = {0, len(keys), max(0, len(keys) - 1)}
    power = 1
    while power <= len(keys):
        result.update((power - 1, power, min(len(keys), power + 1)))
        power *= 2
    # Uniform samples also catch births/repetitions away from power boundaries.
    result.update(len(keys) * j // 32 for j in range(33))
    return result


def run_stream(keys: list[int], checks: Checks, exhaustive: bool) -> dict:
    model = Model(checks)
    selected = set(range(len(keys) + 1)) if exhaustive else sample_counts(keys)
    labels = sorted(set(keys))
    query_keys = sorted({*labels, max(labels, default=0) + 1, -1}) if exhaustive else sorted({
        *labels[:3], *labels[-3:], *(labels[len(labels) // 2:len(labels) // 2 + 1]),
        max(labels, default=0) + 1, -1})
    retained: list[tuple[Frame, tuple[Interval, ...], int, Route]] = []
    for count in range(len(keys) + 1):
        if count:
            model.append(keys[count - 1])
        if count not in selected:
            continue
        frame = model.frame()
        cover = model.check_frame(frame)
        model.check_live_mass(frame)
        for key in query_keys:
            route = model.query(frame, key, cover, False)
            retained.append((frame, cover, key, route))
    frozen_classification = tuple(model.full.items())
    for frame, cover, key, expected in retained:
        assert model.query(frame, key, cover, True) == expected
    assert tuple(model.full.items()) == frozen_classification
    # One independent source pass checks every completed snapshot; repeatedly
    # rescanning every hot-key prefix would make this oracle needlessly quadratic.
    expected: dict[int, tuple[int, int]] = {}
    assert model.snapshots[0] == expected
    for position, key in enumerate(keys):
        expected[key] = (position, expected.get(key, (0, 0))[1] + 1)
        if position + 1 in model.snapshots:
            assert model.snapshots[position + 1] == expected
    checks.streams += 1
    return {"events": len(keys), "distinct": len(model.heads), "selected_checkpoints": len(selected),
            "query_keys": len(query_keys), "retained_queries": len(retained),
            "full_nonleaves": sum(full for node, full in model.full.items() if node.mass > 1),
            "plain_nonleaves": sum(not full for node, full in model.full.items() if node.mass > 1),
            "completed_snapshot_rows": sum(map(len, model.snapshots.values())),
            "peak_sampled_live_mass": model.peak_live_mass,
            "maximum_sampled_live_mass_over_distinct": model.peak_live_ratio}


def targeted_lookup(checks: Checks) -> dict:
    rejected = 0
    for positions, cut, count, old in [([], 3, 5, 1), ([3], 3, 5, 1),
                                       ([0, 1], 3, 5, 1), ([0], 2, 1, 1),
                                       ([0], 1, 2, 2), ([0], 0, 2, -1)]:
        try:
            clipped_count(positions, cut, count, old)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError("invalid posting/snapshot boundary accepted")
    checks.failure_checks += rejected
    # A long-future hot key must not enlarge an old window's search interval.
    positions = list(range(131_073))
    cases = []
    for cut, count in ((1, 2), (511, 513), (65_530, 65_539), (65_538, 65_539)):
        got, comparisons = clipped_count(positions, cut, count, cut)
        assert got == count and comparisons <= (count - cut).bit_length()
        cases.append({"cut": cut, "checkpoint": count, "future_postings": len(positions) - count,
                      "search_comparisons": comparisons})
    return {"invalid_boundaries_rejected": rejected, "long_future_clipping": cases}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, default=HERE / "hereditary-plain-evidence.json")
    args = parser.parse_args()
    checks = Checks()
    targeted = targeted_lookup(checks)
    for length in range(9):
        for keys in itertools.product((1, 4, 16), repeat=length):
            run_stream(list(keys), checks, True)
    exhaustive = asdict(checks)
    # At t=12 the completed snapshot is s=7. The rare key 1 has latest
    # position 7 inside the ready Plain interval [4,8), whose mass is 4>D=3.
    # A snapshot-route boundary at position 6 also opens that Plain ancestor.
    # Short exhaustive strings end before this first targeted configuration.
    targeted["plain_recent_and_boundary_ancestors"] = run_stream(
        [0, 1, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 2, 0], checks, True)
    screens = []
    for count in (0, 1, 2, 3, 37, 257, 4099, 65539):
        for pattern in ("fresh", "hot", "marker_fresh", "mixed_4096", "late_births", "sparse_births"):
            if pattern == "fresh":
                keys = list(range(count))
            elif pattern == "hot":
                keys = [7] * count
            elif pattern == "marker_fresh":
                keys = [0 if i % 2 == 0 else i // 2 + 1 for i in range(count)]
            elif pattern == "mixed_4096":
                keys = [(i * 2053) % 4096 for i in range(count)]
            elif pattern == "late_births":
                keys = [0 if i < count * 3 // 4 else i + 1 for i in range(count)]
            else:
                keys = [i + 1 if i % 257 == 0 else 0 for i in range(count)]
            screens.append({"pattern": pattern, **run_stream(keys, checks, False)})
    assert checks.recent_routes_with_plain_ancestor > 0
    assert checks.snapshot_routes_with_plain_ancestor > 0
    assert checks.snapshot_routes_with_different_boundary_key > 0
    source = Path(__file__).resolve()
    evidence = {
        "schema": "ats-hereditary-plain-geometry-v1",
        "scope": "cap-one source closure, delayed exclusion geometry, original snapshots and clipped posting lookup",
        "limits": ["No cryptographic proof, typed native verifier or semantic certification is implemented here.",
                   "Snapshot copies, literal covers and source scans are independent oracles, not online work.",
                   "Live mass is a geometry envelope, excluding kernel constants, hashes, metadata and allocator costs.",
                   "The future controller must discard child runs at Plain-parent preparation as modeled.",
                   "No wall-clock performance, secure PQ parameters, novelty or SOTA improvement is established."],
        "exhaustive_alphabet": [1, 4, 16], "exhaustive_maximum_length": 8,
        "exhaustive_totals_including_targeted": exhaustive, "all_totals": asdict(checks),
        "targeted": targeted, "screens": screens,
        "source_fingerprints": [{"path": str(source.relative_to(ROOT)), "bytes": source.stat().st_size,
                                  "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}],
    }
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"evidence": str(args.evidence), "totals": asdict(checks)}, sort_keys=True))


if __name__ == "__main__":
    main()
