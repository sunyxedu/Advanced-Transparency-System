#!/usr/bin/env python3
"""Exact index-only check of publication-delayed net-buffer hashing.

Eager and deferred modes use the same net transitions and body grammar.
Historical proofs contain only immutable bodies. Scalar allowances, pair
movements and actual body hashes are separate counters, never timings.
Python containers, debug images and traces are not a native-space theorem.
Raw mapping, source/RowLog openings, certificates and secure parameters are
outside this diagnostic.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field, replace
from hashlib import sha256
import itertools
import json
from pathlib import Path
from random import Random


CONTEXT = b"single-child-authenticated-buffer-exact-v1\0"


class BadProof(ValueError):
    pass


class Profile:
    def __init__(self, bits: int, b: int):
        if type(bits) is not int or type(b) is not int or not 8 <= bits <= 32 or b < 1:
            raise ValueError("invalid profile")
        budget = 4 * bits * b
        if budget >= 1 << bits:
            raise ValueError("profile word overflow")
        self.bits, self.b, self.budget = bits, b, budget
        self.width = (bits + 7) // 8
        base = sha256(CONTEXT + str((bits, budget, b)).encode()).digest()
        self.tag = sha256(b"single-child-net-replay-v1\0" + base).digest()

    def number(self, x: int) -> bytes:
        if type(x) is not int or not 0 <= x < 1 << self.bits:
            raise ValueError("word overflow")
        return x.to_bytes(self.width, "big")

    def digest(self, kind: bytes, body: bytes) -> bytes:
        return sha256(CONTEXT + self.tag + kind + body).digest()

    def empty(self, lo: int, height: int) -> bytes:
        return self.digest(b"E", self.number(lo) + self.number(height))

    @property
    def byte_bound(self) -> int:
        return 65 + (4 + 4 * self.b) * self.width

    def encode(self, n: Node, children: tuple[bytes, ...]) -> bytes:
        if n.height == 0:
            return b"L" + self.number(n.lo) + self.number(n.last + 1)
        assert len(n.rows) <= 2 * self.b and len(children) == 2
        return (b"N" + b"".join(self.number(x) for x in
                               (n.lo, n.height, n.last + 1, len(n.rows)))
                + b"".join(children)
                + b"".join(self.number(e.slot) + self.number(e.row + 1) for e in n.rows))

    def decode(self, blob: bytes) -> tuple[int, int, int, tuple, tuple]:
        if type(blob) is not bytes or not blob or len(blob) > self.byte_bound:
            raise BadProof("body size")
        pos = 1

        def number() -> int:
            nonlocal pos
            end = pos + self.width
            if end > len(blob):
                raise BadProof("truncated word")
            x = int.from_bytes(blob[pos:end], "big")
            pos = end
            if x >= 1 << self.bits:
                raise BadProof("word padding")
            return x

        if blob[:1] == b"L":
            lo, last = number(), number() - 1
            if last < 0 or pos != len(blob):
                raise BadProof("leaf grammar")
            return lo, 0, last, (), ()
        if blob[:1] != b"N":
            raise BadProof("body tag")
        lo, height, last, count = number(), number(), number() - 1, number()
        if not 1 <= height <= self.bits or last < 0 or count > 2 * self.b:
            raise BadProof("node header")
        if lo % (1 << height) or lo + (1 << height) > 1 << self.bits or pos + 64 > len(blob):
            raise BadProof("interval or children")
        children = blob[pos:pos + 32], blob[pos + 32:pos + 64]
        pos += 64
        pairs = tuple((number(), number() - 1) for _ in range(count))
        if (pos != len(blob)
                or any(not lo <= s < lo + (1 << height) or not 0 <= r <= last for s, r in pairs)
                or any(x[1] >= y[1] for x, y in zip(pairs, pairs[1:]))
                or len({s for s, _ in pairs}) != len(pairs)):
            raise BadProof("pending pairs")
        return lo, height, last, children, pairs


@dataclass
class Entry:
    slot: int
    row: int
    live: bool = True
    selected: bool = False


@dataclass
class Node:
    lo: int
    height: int
    last: int = -1
    rows: list[Entry] = field(default_factory=list)
    slots: list[Entry] = field(default_factory=list)
    children: list[Node | None] = field(default_factory=lambda: [None, None])
    cached: int | None = None


@dataclass(frozen=True)
class Record:
    blob: bytes
    digest: bytes
    children: tuple[int | None, ...]


@dataclass(frozen=True)
class Checkpoint:
    rows: int
    slots: int
    capacity: int
    bits: int
    b: int
    root: bytes
    handle: int | None = field(compare=False)


class Net:
    def __init__(self, b: int, deferred: bool, bits: int = 16):
        self.p = Profile(bits, b)
        self.deferred = deferred
        self.root: Node | None = None
        self.nodes: list[Node] = []
        self.archive: list[Record] = []
        self.empty_cache: dict[tuple[int, int], bytes] = {}
        self.rows, self.slots, self.capacity = 0, 0, 1
        self.growths = self.flushes = self.merge_allowance = self.routing_visits = 0
        self.nonchronological = self.hash_input_bytes = self.freeze_visits = 0
        self.receives_by_height: Counter = Counter()
        self.fresh_by_height: Counter = Counter()
        self.fresh_start: int | None = None
        self.moves: list[int] = []
        self.initial_heights: list[int] = []
        self.checkpoints: list[Checkpoint] = []
        self.publication_hashes: list[int] = []
        self.publish()

    def new_node(self, lo: int, height: int) -> Node:
        n = Node(lo, height)
        self.nodes.append(n)
        return n

    def empty(self, lo: int, height: int) -> bytes:
        key = lo, height
        if key not in self.empty_cache:
            self.empty_cache[key] = self.p.empty(lo, height)
        return self.empty_cache[key]

    def freeze(self, n: Node | None, lo: int, height: int) -> tuple[int | None, bytes]:
        self.freeze_visits += 1
        if n is None:
            return None, self.empty(lo, height)
        assert (n.lo, n.height) == (lo, height)
        if n.cached is not None:
            return n.cached, self.archive[n.cached].digest
        refs = () if not height else tuple(
            self.freeze(n.children[side], lo + side * (1 << (height - 1)), height - 1)
            for side in (0, 1))
        blob = self.p.encode(n, tuple(d for _, d in refs))
        assert len(blob) <= self.p.byte_bound
        self.hash_input_bytes += len(blob)
        n.cached = len(self.archive)
        digest = self.p.digest(b"B", blob)
        self.archive.append(Record(blob, digest, tuple(h for h, _ in refs)))
        return n.cached, digest

    def receive(self, n: Node | None, lo: int, height: int,
                rows: list[Entry], slots: list[Entry], root_call: bool) -> Node:
        b = self.p.b
        assert len(rows) == len(slots) and 1 <= len(rows) <= b
        assert all(lo <= e.slot < lo + (1 << height) for e in rows)
        assert all(x.row < y.row for x, y in zip(rows, rows[1:]))
        assert all(x.slot < y.slot for x, y in zip(slots, slots[1:]))
        if not root_call:
            assert len(rows) == b
            self.receives_by_height[height] += 1
        if self.fresh_start is not None:
            self.fresh_by_height[height] += sum(e.row >= self.fresh_start for e in rows)
        if n is None:
            n = self.new_node(lo, height)
        if not root_call and rows[0].row <= n.last:
            self.nonchronological += 1
        n.last, n.cached = max(n.last, rows[-1].row), None
        if not height:
            assert len(rows) == 1
            return n

        old, merged, i, j = n.slots, [], 0, 0
        while i < len(old) and j < len(slots):
            x, y = old[i], slots[j]
            if x.slot < y.slot:
                merged.append(x); i += 1
            elif y.slot < x.slot:
                merged.append(y); j += 1
            else:
                assert x.row < y.row
                x.live = False
                merged.append(y); i += 1; j += 1
        merged.extend(old[i:]); merged.extend(slots[j:])
        retained = [x for x in n.rows if x.live]
        ordered, i, j = [], 0, 0
        while i < len(retained) and j < len(rows):
            assert retained[i].row != rows[j].row
            if retained[i].row < rows[j].row:
                ordered.append(retained[i]); i += 1
            else:
                ordered.append(rows[j]); j += 1
        ordered.extend(retained[i:]); ordered.extend(rows[j:])
        self.merge_allowance += 3 * len(old) + 3 * len(rows) + len(merged)
        assert len(merged) == len(ordered) <= 3 * b
        n.slots, n.rows = merged, ordered
        if len(merged) > 2 * b:
            mid = lo + (1 << (height - 1))
            left = sum(x.slot < mid for x in merged)
            side = int(left < len(merged) - left)
            chosen = merged[-b:] if side else merged[:b]
            assert all(int(x.slot >= mid) == side for x in chosen)
            for x in chosen:
                x.selected = True
                self.moves[x.row] += 1
                assert self.moves[x.row] <= self.initial_heights[x.row]
            moved = [x for x in ordered if x.selected]
            moved_slots = [x for x in merged if x.selected]
            n.rows = [x for x in ordered if not x.selected]
            n.slots = [x for x in merged if not x.selected]
            self.routing_visits += 5 * len(merged)
            for x in moved:
                x.selected = False
            self.flushes += 1
            child_lo = mid if side else lo
            n.children[side] = self.receive(n.children[side], child_lo, height - 1,
                                            moved, moved_slots, False)
            if not self.deferred:
                self.freeze(n.children[side], child_lo, height - 1)
        return n

    def append(self, slot: int) -> None:
        if (type(slot) is not int or not 0 <= slot <= self.slots
                or self.rows + 1 >= 1 << self.p.bits or slot >= 1 << self.p.bits):
            raise ValueError("invalid assignment before mutation")
        row = self.rows
        self.rows += 1
        self.slots += int(slot == self.slots)
        while slot >= self.capacity:
            h = self.capacity.bit_length() - 1
            if not self.deferred:
                self.freeze(self.root, 0, h)
            n = self.new_node(0, h + 1)
            n.children[0], n.last = self.root, row - 1
            self.root, self.capacity = n, self.capacity * 2
            self.growths += 1
        h = self.capacity.bit_length() - 1
        self.initial_heights.append(h)
        self.moves.append(0)
        e = Entry(slot, row)
        self.root = self.receive(self.root, 0, h, [e], [e], True)

    def publish(self) -> Checkpoint:
        before = len(self.archive)
        # Only this diagnostic scans mutable nodes. freeze() follows dirty links.
        dirty = sum(n.cached is None for n in self.nodes)
        handle, root = self.freeze(self.root, 0, self.capacity.bit_length() - 1)
        assert len(self.archive) - before == dirty
        self.publication_hashes.append(len(self.archive) - before)
        cp = Checkpoint(self.rows, self.slots, self.capacity, self.p.bits, self.p.b, root, handle)
        self.checkpoints.append(cp)
        return cp

    def proof(self, cp: Checkpoint, slot: int) -> tuple[bytes, ...]:
        if type(slot) is not int or not 0 <= slot < cp.capacity:
            raise ValueError("query range")
        handle, out = cp.handle, []
        while handle is not None:
            r = self.archive[handle]
            out.append(r.blob)
            lo, h, _, _, pairs = self.p.decode(r.blob)
            if not h or any(s == slot for s, _ in pairs):
                break
            handle = r.children[int(slot >= lo + (1 << (h - 1)))]
        return tuple(out)

    def image(self, n: Node | None = None, *, root: bool = True) -> dict[int, int]:
        if root:
            n = self.root
        if n is None:
            return {}
        if not n.height:
            return {n.lo: n.last}
        out = {}
        for child in n.children:
            out.update(self.image(child, root=False))
        out.update((e.slot, e.row) for e in n.rows)
        return out

    def accounting(self) -> dict:
        assert sum(self.moves) == self.p.b * self.flushes <= sum(self.initial_heights)
        assert sum(self.receives_by_height.values()) == self.flushes
        assert all(f * self.p.b <= self.rows for f in self.receives_by_height.values())
        assert self.merge_allowance <= 12 * self.p.b * (self.rows + self.flushes)
        assert self.routing_visits <= 15 * self.p.b * self.flushes
        E = len(self.checkpoints)
        cap = E + self.growths + sum(
            min(E * ((self.slots + (1 << h) - 1) >> h), f)
            for h, f in self.receives_by_height.items())
        if self.deferred:
            assert len(self.archive) <= cap
            assert self.freeze_visits <= 3 * len(self.archive) + E
        return dict(rows=self.rows, slots=self.slots, b=self.p.b, publications=E,
                    growths=self.growths, flushes=self.flushes, moved_pairs=sum(self.moves),
                    merge_allowance=self.merge_allowance, routing_visits=self.routing_visits,
                    body_hashes=len(self.archive), body_bytes=self.hash_input_bytes,
                    empty_hashes=len(self.empty_cache), capture_bound=cap,
                    maximum_publication_hashes=max(self.publication_hashes),
                    nonchronological_batches=self.nonchronological,
                    receives_by_height=dict(self.receives_by_height))


def verify(cp: Checkpoint, slot: int, frames: tuple[bytes, ...]) -> int | None:
    """Only a pinned checkpoint and body packet; no archive or current state."""
    p = Profile(cp.bits, cp.b)
    if (type(cp.rows) is not int or type(cp.slots) is not int or type(cp.capacity) is not int
            or not 0 <= cp.slots <= cp.rows < 1 << p.bits
            or cp.capacity != 1 << (max(1, cp.slots) - 1).bit_length()
            or type(cp.root) is not bytes or len(cp.root) != 32
            or type(slot) is not int or not 0 <= slot < cp.capacity
            or type(frames) is not tuple):
        raise BadProof("checkpoint")
    lo, height, expected, ceiling = 0, cp.capacity.bit_length() - 1, cp.root, cp.rows - 1
    if len(frames) > height + 1:
        raise BadProof("too many frames")
    used, answer = 0, None
    while expected != p.empty(lo, height):
        if used == len(frames):
            raise BadProof("missing frame")
        blob = frames[used]
        used += 1
        if type(blob) is not bytes or len(blob) > p.byte_bound or p.digest(b"B", blob) != expected:
            raise BadProof("body binding")
        node_lo, node_h, last, children, pairs = p.decode(blob)
        if (node_lo, node_h) != (lo, height) or last > ceiling:
            raise BadProof("node bounds")
        ceiling = last
        if not height:
            answer = last
            break
        hit = [r for s, r in pairs if s == slot]
        if hit:
            answer = hit[0]
            break
        mid = lo + (1 << (height - 1))
        side = int(slot >= mid)
        expected, lo, height = children[side], mid if side else lo, height - 1
    if used != len(frames):
        raise BadProof("unused frames")
    return answer


def rejected(cp: Checkpoint, slot: int, frames: tuple[bytes, ...]) -> bool:
    try:
        verify(cp, slot, frames)
    except ValueError:
        return True
    return False


def main(output: Path) -> None:
    counts = Counter()
    comparisons = []
    rng = Random(2026111507)

    def run(stream: list[int], b: int, stride: int, label: str) -> None:
        eager, lazy = Net(b, False), Net(b, True)
        oracle = {}
        D = max(stream, default=-1) + 1
        for row, slot in enumerate(stream):
            eager.append(slot); lazy.append(slot)
            oracle[slot] = row
            if D <= 16 or row == len(stream) - 1:
                assert eager.image() == lazy.image() == oracle
                counts["current_image_checks"] += 1
            if (row + 1) % stride == 0 or row + 1 == len(stream):
                assert eager.publish() == lazy.publish()
                counts["equal_published_roots"] += 1
        a, z = eager.accounting(), lazy.accounting()
        for field in ("flushes", "moved_pairs", "merge_allowance", "routing_visits", "receives_by_height"):
            assert a[field] == z[field], field
        assert z["body_hashes"] <= a["body_hashes"]
        counts["nonchronological_batches"] += z["nonchronological_batches"]
        counts["fixtures"] += 1
        counts["assignments"] += len(stream)
        if label != "exhaustive":
            comparisons.append(dict(label=label, stride=stride, eager=a, deferred=z))

        cps = lazy.checkpoints
        selected = cps if len(cps) <= 20 else cps[::max(1, len(cps) // 18)] + cps[-1:]
        eager.root = lazy.root = None
        eager.nodes = lazy.nodes = []  # Disable the live state before all old queries.
        for cp in selected:
            expected = {s: r for r, s in enumerate(stream[:cp.rows])}
            slots = range(cp.capacity) if cp.capacity <= 16 else sorted({0, cp.slots // 2, cp.slots - 1, cp.capacity - 1})
            for slot in slots:
                frames = lazy.proof(cp, slot)
                assert verify(cp, slot, frames) == expected.get(slot)
                counts["detached_historical_queries"] += 1
                malformed = frames[:-1] if frames else (b"unexpected",)
                assert rejected(cp, slot, malformed)
                counts["malformed_rejections"] += 1
                if frames:
                    altered = frames[0][:-1] + bytes([frames[0][-1] ^ 1])
                    assert rejected(cp, slot, (altered,) + frames[1:])
                    counts["changed_body_rejections"] += 1
                if cp.root != cps[-1].root:
                    assert rejected(replace(cp, root=cps[-1].root), slot, frames)
                    counts["wrong_root_rejections"] += 1
                assert rejected(replace(cp, b=b + 1), slot, frames)
                counts["wrong_profile_rejections"] += 1

    for length in range(6):
        for seq in itertools.product(range(3), repeat=length):
            largest = -1
            for s in seq:
                if s > largest + 1:
                    break
                largest = max(largest, s)
            else:
                for b in (1, 2, 4):
                    for stride in (1, 3, 8):
                        run(list(seq), b, stride, "exhaustive")
    for D in (17, 65, 256, 1024):
        random_stream = list(range(D)) + [rng.randrange(D) for _ in range(D)]
        if D & (D - 1):
            streams = [("random", random_stream)]
        else:
            bits = D.bit_length() - 1
            reverse = [int(f"{i:0{bits}b}"[::-1], 2) for i in range(D)]
            streams = [("random", random_stream), ("digit_reversal", list(range(D)) + reverse)]
        for label, stream in streams:
            for b in (1, 2, 4, 8):
                for stride in sorted({1, b, 16, 128, len(stream)}):
                    run(stream, b, stride, f"{label}_{D}")

    movement = []
    for D in (64, 256, 1024):
        for b in (1, 2, 4, 8):
            n = Net(b, True)
            for s in range(D):
                n.append(s)
            n.publish()
            n.fresh_start = n.rows
            bits = D.bit_length() - 1
            before = sum(n.moves)
            for i in range(D):
                n.append(int(f"{i:0{bits}b}"[::-1], 2))
            n.publish()
            rows = []
            for d in range(1, bits + 1):
                floor = max(0, D - 2 * b * ((1 << d) - 1))
                got = n.fresh_by_height[bits - d]
                assert got >= floor
                rows.append(dict(depth=d, fresh_arrivals=got, floor=floor))
                counts["fresh_movement_depth_bounds"] += 1
            movement.append(dict(slots=D, b=b, moved_in_suffix=sum(n.moves) - before, depths=rows))

    for deferred in (False, True):
        n = Net(1, deferred, bits=8)
        n.append(0)
        cp = n.publish()
        for invalid in (-1, True, 2):
            try:
                n.append(invalid)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid append accepted")
            assert n.publish() == cp
            counts["pre_mutation_range_rejections"] += 1
        frames = n.proof(cp, 0)
        for invalid in (replace(cp, rows=True), replace(cp, slots=True), replace(cp, capacity=True)):
            assert rejected(invalid, 0, frames)
            counts["canonical_checkpoint_rejections"] += 1
        for _ in range(254):
            n.append(0)
        cp = n.publish()
        try:
            n.append(0)
        except ValueError:
            pass
        else:
            raise AssertionError("word capacity accepted")
        assert n.publish() == cp
        counts["pre_mutation_capacity_rejections"] += 1

    assert counts["nonchronological_batches"] > 0
    assert any(c["deferred"]["body_hashes"] < c["eager"]["body_hashes"] for c in comparisons)
    result = dict(source_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                  counts=dict(counts), comparisons=comparisons, movement_bounds=movement,
                  performance_measurement=False, scalar_work_identical_between_modes=True,
                  direct_old_proofs_after_current_state_removed=True,
                  same_body_grammar_as_original_net_model=True,
                  raw_and_certificate_protocol_implemented=False,
                  concrete_security_or_native_allocator_instantiated=False)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(counts=dict(counts), comparisons=len(comparisons)), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    main(parser.parse_args().output)
