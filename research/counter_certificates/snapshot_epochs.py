"""Finite model of ordered first-write capture and distinct-count stage cuts.

No authenticated query protocol or timing claim. Key lookup/predecessor search
is an explicit caller obligation. Python container allocations are not the
constant-body service counted here; a native realization needs stable storage.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Head:
    position: int
    count: int
    payload: int


@dataclass
class Row:
    key: int
    head: Head
    next_id: int | None
    captured_generation: int = -1
    saved: tuple[Head, int | None] | None = None


@dataclass
class CaptureWork:
    starts: int = 0
    updates: int = 0
    inserts: int = 0
    saves: int = 0
    captures: int = 0
    saved_consumed: int = 0
    peak_saved: int = 0
    # Structural counts for a standard streaming binary Merkle catalog.
    catalog_leaves: int = 0
    catalog_branches: int = 0
    maximum_branches_per_capture: int = 0


@dataclass(frozen=True)
class Snapshot:
    cut: int
    # Ownership transfers on completion; the builder never mutates this list
    # afterwards. Heads and row pairs are immutable. It is not copied at finish.
    rows: list[tuple[int, Head]]


class OrderedCapture:
    def __init__(self) -> None:
        self.rows: list[Row] = []
        self.first: int | None = None
        self.generation = -1
        self.cut = 0
        self.limit = 0
        self.cursor: int | None = None
        self.output: list[tuple[int, Head]] = []
        self.saved_live = 0
        self.started = False
        self.work = CaptureWork()

    def begin(self, cut: int) -> Snapshot | None:
        if self.cursor is not None or self.saved_live or (self.started and self.output):
            raise ValueError("previous capture has not transferred its output")
        if cut < self.cut or (self.started and cut == self.cut):
            raise ValueError("cuts must increase")
        self.started = True
        self.generation += 1
        self.cut = cut
        self.limit = len(self.rows)
        self.cursor = self.first
        self.work.starts += 1
        if self.limit == 0:
            if self.cursor is not None:
                raise ValueError("invalid empty list")
            return Snapshot(cut, [])
        return None

    def _save_before_change(self, index: int) -> None:
        row = self.rows[index]
        if (self.cursor is not None and index < self.limit
                and row.captured_generation != self.generation and row.saved is None):
            row.saved = (row.head, row.next_id)
            self.saved_live += 1
            self.work.saves += 1
            self.work.peak_saved = max(self.work.peak_saved, self.saved_live)

    def replace(self, index: int, key: int, head: Head) -> None:
        if not 0 <= index < len(self.rows) or self.rows[index].key != key:
            raise ValueError("caller supplied the wrong stable key ID")
        self._save_before_change(index)
        self.rows[index].head = head
        self.work.updates += 1

    def insert(self, key: int, head: Head, predecessor: int | None) -> int:
        if predecessor is None:
            successor = self.first
        else:
            if not 0 <= predecessor < len(self.rows) or self.rows[predecessor].key >= key:
                raise ValueError("invalid predecessor")
            successor = self.rows[predecessor].next_id
        if successor is not None and self.rows[successor].key <= key:
            raise ValueError("key does not belong between the supplied neighbors")
        index = len(self.rows)
        if predecessor is None:
            self.first = index
        else:
            self._save_before_change(predecessor)
            self.rows[predecessor].next_id = index
        self.rows.append(Row(key, head, successor))
        self.work.inserts += 1
        return index

    def advance_one(self) -> Snapshot | None:
        if self.cursor is None:
            return None
        index = self.cursor
        if not 0 <= index < self.limit:
            raise ValueError("capture followed a post-cut row")
        row = self.rows[index]
        if row.captured_generation == self.generation:
            raise ValueError("capture revisited a row")
        if row.saved is None:
            head, successor = row.head, row.next_id
        else:
            head, successor = row.saved
            row.saved = None
            self.saved_live -= 1
            self.work.saved_consumed += 1
        if head.position >= self.cut:
            raise ValueError("captured a post-cut head")
        if self.output and self.output[-1][0] >= row.key:
            raise ValueError("old key order is not increasing")
        self.output.append((row.key, head))
        row.captured_generation = self.generation
        self.cursor = successor
        self.work.captures += 1
        rank = len(self.output)
        # Binary carry count; finishing folds the remaining peaks once.
        branches = (rank & -rank).bit_length() - 1
        if self.cursor is None:
            if rank != self.limit or self.saved_live:
                raise ValueError("old list ended before every frozen row was captured")
            branches += rank.bit_count() - 1
        elif rank >= self.limit:
            raise ValueError("old list contains too many rows")
        self.work.catalog_leaves += 1
        self.work.catalog_branches += branches
        self.work.maximum_branches_per_capture = max(self.work.maximum_branches_per_capture, branches)
        if self.cursor is not None:
            return None
        result = Snapshot(self.cut, self.output)
        self.output = []
        return result


@dataclass(frozen=True)
class Frame:
    count: int
    distinct: int
    stage: int
    base_snapshot: int
    previous_start: int
    current_start: int
    next_boundary: int


class EpochSchedule:
    """Updates are supplied with IDs/predecessors from a separate key index."""

    def __init__(self) -> None:
        self.capture = OrderedCapture()
        empty = self.capture.begin(0)
        assert empty is not None
        self.snapshots = [empty]
        self.count = 0
        self.stage = 0
        self.previous_start = 0
        self.current_start = 0
        self.next_boundary = 1
        self.base_snapshot = 0
        self.completed_rows = 0
        self.maximum_saved_per_append = 0
        self.maximum_captured_per_append = 0

    def frame(self) -> Frame:
        return Frame(self.count, len(self.capture.rows), self.stage, self.base_snapshot,
                     self.previous_start, self.current_start, self.next_boundary)

    def append(self, key: int, head: Head, key_id: int | None, predecessor: int | None) -> Frame:
        if head.position != self.count or head.count < 1 or head.count > self.count + 1:
            raise ValueError("invalid global head coordinates")
        saves, captures = self.capture.work.saves, self.capture.work.captures
        if key_id is None:
            self.capture.insert(key, head, predecessor)
        else:
            if predecessor is not None:
                raise ValueError("replacement does not use a predecessor")
            self.capture.replace(key_id, key, head)
        finished = self.capture.advance_one()
        self.count += 1
        if finished is not None:
            if self.count != self.next_boundary or finished.cut != self.current_start:
                raise ValueError("snapshot completed outside its assigned stage")
            self.completed_rows += len(finished.rows)
            self.snapshots.append(finished)
            self.base_snapshot = len(self.snapshots) - 1
        if self.count == self.next_boundary:
            if self.stage > 0 and finished is None:
                raise ValueError("stage ended without its complete snapshot")
            self.previous_start = self.current_start
            self.current_start = self.count
            self.stage += 1
            self.next_boundary = self.count + max(1, len(self.capture.rows))
            if self.capture.begin(self.count) is not None:
                raise ValueError("a nonempty Event prefix must contain a key")
        self.maximum_saved_per_append = max(self.maximum_saved_per_append, self.capture.work.saves - saves)
        self.maximum_captured_per_append = max(self.maximum_captured_per_append, self.capture.work.captures - captures)
        return self.frame()
