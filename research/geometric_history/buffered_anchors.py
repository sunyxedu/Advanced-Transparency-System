"""Finite hashed-buffer/retention model, not a production log or benchmark.

The arena counts mutable controls, immutable bodies and queued decrements.
Python containers and JSON are relation encodings, not the packed RAM codec.
Certificates and the complete counted raw-history adapter are separate.
"""

from collections import Counter, deque
from dataclasses import dataclass, field
from hashlib import sha256
import json


def digest(kind, *values):
    return sha256(json.dumps(["buffered-anchors/v1", kind, values],
                            separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Pair:
    slot: int
    row: int


@dataclass
class Control:
    lo: int
    height: int
    last: int = -1
    slots: list = field(default_factory=list)
    rows: list = field(default_factory=list)


@dataclass(frozen=True)
class Wire:
    width: int
    batch: int
    lo: int
    height: int
    last: int
    pairs: tuple
    children: tuple

    def root(self):
        return digest("body", self.width, self.batch, self.lo, self.height,
                      self.last, self.pairs, self.children)


@dataclass
class Object:
    data: Control | Wire
    edges: list
    root: str | None = None


class Arena:
    degree = 5

    def __init__(self):
        self.objects, self.counts, self.roots = {}, Counter(), {}
        self.queue = deque()
        self.next_id = self.allocated = self.deleted = self.tasks = 0
        self.enqueued = self.largest_budget = self.peak_objects = 0

    def new(self, data, edges):
        assert len(edges) <= self.degree
        self.next_id += 1
        handle = self.next_id
        self.objects[handle] = Object(data, list(edges),
                                      data.root() if isinstance(data, Wire) else None)
        self.counts[handle] = 0
        for child in edges:
            self.pin(child)
        self.allocated += 1
        self.peak_objects = max(self.peak_objects, len(self.objects))
        return handle

    def pin(self, handle):
        if handle is not None:
            assert handle in self.objects
            self.counts[handle] += 1

    def release(self, handle):
        if handle is not None:
            assert handle in self.objects
            self.queue.append(handle)
            self.enqueued += 1

    def root(self, name, handle):
        old = self.roots.get(name)
        if old == handle:
            return
        self.pin(handle)
        if handle is None:
            self.roots.pop(name, None)
        else:
            self.roots[name] = handle
        self.release(old)

    def edge(self, owner, index, handle):
        obj = self.objects[owner]
        assert isinstance(obj.data, Control)
        old = obj.edges[index]
        if old != handle:
            self.pin(handle)
            obj.edges[index] = handle
            self.release(old)

    def potential(self):
        return (self.degree + 1) * len(self.objects) + len(self.queue)

    def collect(self, budget):
        assert budget >= 0
        self.largest_budget = max(self.largest_budget, budget)
        for _ in range(budget):
            if not self.queue:
                break
            before = self.potential()
            handle = self.queue.popleft()
            self.counts[handle] -= 1
            assert self.counts[handle] >= 0
            if self.counts[handle] == 0:
                obj = self.objects.pop(handle)
                del self.counts[handle]
                for child in obj.edges:
                    self.release(child)
                self.deleted += 1
            self.tasks += 1
            assert self.potential() <= before - 1

    def reachable(self, roots=None):
        todo = list(self.roots.values() if roots is None else roots)
        reached = set()
        while todo:
            handle = todo.pop()
            if handle is None or handle in reached:
                continue
            assert handle in self.objects
            reached.add(handle)
            todo.extend(self.objects[handle].edges)
        return reached

    def audit(self):
        expected = Counter(self.roots.values()) + Counter(self.queue)
        for obj in self.objects.values():
            assert len(obj.edges) <= self.degree
            expected.update(x for x in obj.edges if x is not None)
        assert all(self.counts[x] == expected[x] for x in self.objects)
        assert not (set(expected) - self.objects.keys())
        reached = self.reachable()
        if not self.queue:
            assert reached == self.objects.keys()
        return reached


def empty(width, batch, lo, height):
    return digest("empty", width, batch, lo, height)


@dataclass(frozen=True)
class Checkpoint:
    cut: int
    slots: int
    capacity: int
    width: int
    batch: int
    root: str
    handle: int | None


class Net:
    def __init__(self, arena, width, budget, slots=0):
        self.arena, self.width, self.budget = arena, width, budget
        self.batch = max(1, budget // (4 * width))
        self.capacity = 1 << (max(1, slots) - 1).bit_length()
        self.current = None
        self.injections = self.flushes = self.captures = self.growths = 0
        self.moves = self.available_depth = self.merge_visits = 0
        self.out_of_global_order = 0

    def new_control(self, lo, height):
        return self.arena.new(Control(lo, height), [None] * 5)

    def body_root(self, handle, lo, height):
        return (empty(self.width, self.batch, lo, height) if handle is None
                else self.arena.objects[handle].root)

    def capture(self, handle):
        if handle is None:
            return None
        obj = self.arena.objects[handle]
        node = obj.data
        if obj.edges[4] is not None:
            return obj.edges[4]
        children = obj.edges[2:4] if node.height else []
        roots = () if not node.height else tuple(
            self.body_root(child, node.lo + side * (1 << (node.height - 1)),
                           node.height - 1)
            for side, child in enumerate(children))
        wire = Wire(self.width, self.batch, node.lo, node.height, node.last,
                    tuple((e.slot, e.row) for e in node.rows), roots)
        body = self.arena.new(wire, children)
        self.arena.edge(handle, 4, body)
        self.captures += 1
        return body

    def receive(self, handle, lo, height, rows, slots):
        assert 1 <= len(rows) == len(slots) <= self.batch
        if handle is None:
            handle = self.new_control(lo, height)
        obj = self.arena.objects[handle]
        node = obj.data
        assert (node.lo, node.height) == (lo, height)
        assert all(lo <= p.slot < lo + (1 << height) for p in rows)
        assert all(x.row < y.row for x, y in zip(rows, rows[1:]))
        if rows[0].row < node.last:
            self.out_of_global_order += 1
        previous = node.last
        node.last = max(node.last, rows[-1].row)
        self.arena.edge(handle, 4, None)
        if height == 0:
            assert len(rows) == 1 and previous < rows[0].row
            return handle

        old_slots, old_rows = node.slots, node.rows
        i = j = 0
        merged, superseded = [], []
        while i < len(old_slots) and j < len(slots):
            x, y = old_slots[i], slots[j]
            if x.slot < y.slot:
                merged.append(x); i += 1
            elif x.slot > y.slot:
                merged.append(y); j += 1
            else:
                assert x.row < y.row
                superseded.append(x)
                merged.append(y); i += 1; j += 1
        merged.extend(old_slots[i:]); merged.extend(slots[j:])
        # Identity flags implement the two-order merge in the RAM algorithm.
        # The finite model's set is not a deterministic dictionary cost claim.
        dead = {id(x) for x in superseded}
        retained = [x for x in old_rows if id(x) not in dead]
        i = j = 0
        ordered = []
        while i < len(retained) and j < len(rows):
            assert retained[i].row != rows[j].row
            if retained[i].row < rows[j].row:
                ordered.append(retained[i]); i += 1
            else:
                ordered.append(rows[j]); j += 1
        ordered.extend(retained[i:]); ordered.extend(rows[j:])
        self.merge_visits += 3 * len(old_slots) + 3 * len(rows) + len(merged)
        node.slots, node.rows = merged, ordered
        assert len(merged) <= 3 * self.batch
        if len(merged) > 2 * self.batch:
            middle = lo + (1 << (height - 1))
            left = sum(p.slot < middle for p in merged)
            side = 0 if left >= len(merged) - left else 1
            chosen = merged[:self.batch] if side == 0 else merged[-self.batch:]
            marked = {id(x) for x in chosen}
            batch_rows = [x for x in ordered if id(x) in marked]
            node.slots = [x for x in merged if id(x) not in marked]
            node.rows = [x for x in ordered if id(x) not in marked]
            assert all(int(x.slot >= middle) == side for x in chosen)
            self.flushes += 1
            self.moves += self.batch
            child = self.receive(obj.edges[side], middle if side else lo,
                                 height - 1, batch_rows, chosen)
            self.arena.edge(handle, side, child)
            self.arena.edge(handle, 2 + side, self.capture(child))
        return handle

    def inject(self, slot, row, pin_name):
        assert 0 <= slot < 1 << self.width and 0 <= row < 1 << self.width
        while slot >= self.capacity:
            old = self.current
            frozen = self.capture(old)
            node = self.new_control(0, self.capacity.bit_length())
            self.arena.objects[node].data.last = (
                -1 if old is None else self.arena.objects[old].data.last)
            self.arena.edge(node, 0, old)
            self.arena.edge(node, 2, frozen)
            self.current, self.capacity = node, 2 * self.capacity
            self.growths += 1
        height = self.capacity.bit_length() - 1
        pair = Pair(slot, row)
        self.current = self.receive(self.current, 0, height, [pair], [pair])
        self.arena.root(pin_name, self.current)
        self.injections += 1
        self.available_depth += height

    def checkpoint(self, cut, slots):
        handle = self.capture(self.current)
        root = self.body_root(handle, 0, self.capacity.bit_length() - 1)
        return Checkpoint(cut, slots, self.capacity, self.width, self.batch, root, handle)

    def audit(self):
        assert self.moves == self.batch * self.flushes <= self.available_depth
        assert self.merge_visits <= 12 * self.batch * (self.injections + self.flushes)
        if self.current is None:
            return
        todo = [(self.current, True)]
        while todo:
            handle, is_root = todo.pop()
            obj = self.arena.objects[handle]
            node = obj.data
            if not is_root:
                assert obj.edges[4] is not None
            if obj.edges[4] is not None:
                body = self.arena.objects[obj.edges[4]]
                assert body.edges == (obj.edges[2:4] if node.height else [])
            for side, child in enumerate(obj.edges[:2]):
                if child is not None:
                    assert self.arena.objects[child].edges[4] == obj.edges[2 + side]
                    todo.append((child, False))
                else:
                    assert obj.edges[2 + side] is None
        versions = {}
        for handle in self.arena.reachable([self.current]):
            data = self.arena.objects[handle].data
            if isinstance(data, Wire):
                key = data.lo, data.height
                assert key not in versions
                versions[key] = handle


def proof(arena, cp, slot):
    handle, path = cp.handle, []
    while handle is not None:
        obj = arena.objects[handle]
        wire = obj.data
        assert isinstance(wire, Wire)
        path.append(wire)
        if not wire.height or any(s == slot for s, _ in wire.pairs):
            break
        side = int(slot >= wire.lo + (1 << (wire.height - 1)))
        handle = obj.edges[side]
    return tuple(path)


def verify(cp, slot, path):
    def need(condition):
        if not condition:
            raise ValueError("invalid buffered proof")
    need(type(slot) is int and 0 <= slot < cp.capacity)
    need(cp.capacity > 0 and cp.capacity & (cp.capacity - 1) == 0)
    need(0 <= cp.slots <= cp.capacity and 0 <= cp.cut < 1 << cp.width)
    root, lo, height, ceiling = cp.root, 0, cp.capacity.bit_length() - 1, cp.cut - 1
    for i, wire in enumerate(path):
        need(type(wire) is Wire and wire.width == cp.width and wire.batch == cp.batch)
        need((wire.lo, wire.height) == (lo, height) and wire.root() == root)
        need(0 <= wire.last <= ceiling and len(wire.pairs) <= 2 * cp.batch)
        need(all(lo <= s < lo + (1 << height) and 0 <= r <= wire.last
                 for s, r in wire.pairs))
        need(all(x[1] < y[1] for x, y in zip(wire.pairs, wire.pairs[1:])))
        ceiling = wire.last
        if height == 0:
            need(not wire.pairs and not wire.children and i + 1 == len(path))
            return wire.last
        need(len(wire.children) == 2)
        matches = [r for s, r in wire.pairs if s == slot]
        if matches:
            need(i + 1 == len(path))
            return matches[-1]
        middle = lo + (1 << (height - 1))
        side = int(slot >= middle)
        root, lo, height = wire.children[side], middle if side else lo, height - 1
    need(root == empty(cp.width, cp.batch, lo, height))
    return None


class Controller:
    def __init__(self, width=4, budget=64, threshold=16):
        assert width >= 4 and threshold > 0 and threshold & (threshold - 1) == 0
        self.arena = Arena()
        self.primary = Net(self.arena, width, budget)
        self.builder = None
        self.generation = self.cursor = self.copy_limit = 0
        self.latest, self.marks = [], []
        self.cut, self.threshold = 0, threshold
        self.early, self.anchors, self.published = {}, {}, {}
        self.rebuilds, self.retired_stats = [], []
        self.total_injections = self.total_copies = self.skipped_copies = 0
        self.starts = self.switches = self.attempts = 0
        self.peak_potential = self.last_budget = self.queue_boundaries = 0

    def finish(self, before):
        increase = self.arena.potential() - before
        assert increase >= 0
        self.last_budget = increase
        self.arena.collect(increase)
        reached = self.arena.audit()
        self.peak_potential = max(self.peak_potential, 6 * len(reached))
        assert self.arena.potential() <= self.peak_potential
        self.queue_boundaries += bool(self.arena.queue)
        self.primary.audit()
        if self.builder is not None:
            self.builder.audit()

    def feed(self, net, slot, row, name):
        net.inject(slot, row, name)
        self.total_injections += 1

    def append(self, slot):
        assert 0 <= slot <= len(self.latest)
        before = self.arena.potential()
        row = self.cut
        if slot == len(self.latest):
            self.latest.append(row)
            self.marks.append(0)
        else:
            self.latest[slot] = row
        self.cut += 1
        self.feed(self.primary, slot, row, "primary")
        if self.builder is not None:
            self.feed(self.builder, slot, row, "builder")
            self.marks[slot] = self.generation
            copying = self.cursor
            if self.marks[copying] != self.generation:
                self.feed(self.builder, copying, self.latest[copying], "builder")
                self.marks[copying] = self.generation
                self.total_copies += 1
            else:
                self.skipped_copies += 1
            self.cursor += 1
            if self.cursor == self.copy_limit:
                old = self.primary
                self.arena.root("primary", self.builder.current)
                self.arena.root("builder", None)
                self.primary, self.builder = self.builder, None
                self.retired_stats.append(self.stats(old))
                self.rebuilds[-1]["finished"] = self.cut
                assert self.cut <= 2 * self.rebuilds[-1]["started"]
                self.switches += 1
        if self.builder is None and self.cut == 1 << (self.primary.width - 2):
            self.generation += 1
            self.builder = Net(self.arena, 2 * self.primary.width,
                               self.primary.budget, len(self.latest))
            self.cursor, self.copy_limit = 0, len(self.latest)
            self.rebuilds.append(dict(started=self.cut, slots=self.copy_limit,
                                      width=self.primary.width, finished=None))
            self.starts += 1
        assert self.cut < 1 << self.primary.width
        assert self.total_injections <= 3 * self.cut
        self.finish(before)

    @staticmethod
    def stats(net):
        return {key: getattr(net, key) for key in
                ("injections", "flushes", "captures", "growths", "moves",
                 "available_depth", "merge_visits", "out_of_global_order", "batch")}

    def publish(self, accepted=True):
        if self.cut in self.published:
            return self.published[self.cut]
        before = self.arena.potential()
        cp = self.primary.checkpoint(self.cut, len(self.latest))
        self.attempts += 1
        if accepted:
            self.published[self.cut] = cp
            if self.cut < self.threshold:
                self.early[self.cut] = cp
                self.arena.root(f"early:{self.cut}", cp.handle)
            elif self.cut:
                block = self.cut.bit_length() - 1
                self.anchors[block] = cp
                self.arena.root(f"anchor:{block}", cp.handle)
        self.finish(before)
        return cp

    def select(self, cut):
        assert cut in self.published
        if cut < self.threshold:
            return self.early[cut]
        cp = self.anchors[cut.bit_length() - 1]
        assert cut <= cp.cut < 2 * cut
        return cp

    def accounting(self):
        all_stats = self.retired_stats + [self.stats(self.primary)]
        if self.builder is not None:
            all_stats.append(self.stats(self.builder))
        totals = {key: sum(x[key] for x in all_stats) for key in all_stats[0] if key != "batch"}
        assert totals["injections"] == self.total_injections
        assert totals["captures"] <= totals["flushes"] + totals["growths"] + self.attempts
        assert self.total_copies <= sum(x["slots"] for x in self.rebuilds) <= 2 * self.cut
        assert self.arena.allocated - self.arena.deleted == len(self.arena.objects)
        assert self.arena.tasks <= self.arena.enqueued
        return dict(rows=self.cut, slots=len(self.latest), **totals,
                    copies=self.total_copies, skipped_copies=self.skipped_copies,
                    migrations=self.starts, switches=self.switches,
                    allocated=self.arena.allocated, live_and_garbage=len(self.arena.objects),
                    deleted=self.arena.deleted, collection_tasks=self.arena.tasks,
                    queued=len(self.arena.queue), nonempty_queue_boundaries=self.queue_boundaries)
