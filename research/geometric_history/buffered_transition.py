"""Local authenticated net assignment relation, without a semantic certificate.

The verifier receives old/new public roots and disclosed old bodies. It never
reads the producer's arena or mutable tree. JSON/Python are finite encodings;
no packed circuit cost or recursively succinct proof is implemented.
"""

from dataclasses import dataclass

from .buffered_anchors import Arena, Checkpoint, Net, Wire, empty


@dataclass
class Work:
    positions: int = 0
    old_bodies: int = 0
    rebuilt_bodies: int = 0
    forwards: int = 0
    virtual_parents: int = 0
    pairs_read: int = 0
    helper_indices: int = 0
    scalar_visit_allowance: int = 0


@dataclass(frozen=True)
class Disclosure:
    body: Wire | None
    slot_order: tuple[int, ...] = ()


@dataclass
class Entry:
    slot: int
    row: int
    live: bool = True
    selected: bool = False


def verify_update(old, slot, new, openings):
    """Prove exactly one declared vector assignment, not its raw-key routing."""
    def need(condition):
        if not condition:
            raise ValueError("invalid buffered transition")

    need(type(old) is Checkpoint and type(new) is Checkpoint)
    need(type(slot) is int and type(openings) is tuple)
    need(type(old.width) is int and old.width >= 4 and old.batch > 0)
    need(0 <= old.cut < 1 << old.width and 0 <= old.slots <= old.cut)
    need(old.capacity == 1 << (max(1, old.slots) - 1).bit_length())
    need(0 <= slot <= old.slots)
    slots = old.slots + int(slot == old.slots)
    capacity = old.capacity * (2 if slot == old.capacity else 1)
    need(new.cut == old.cut + 1 < 1 << old.width)
    need((new.width, new.batch, new.slots, new.capacity) ==
         (old.width, old.batch, slots, capacity))
    width, batch = old.width, old.batch
    work = Work()
    root = old.root
    height = old.capacity.bit_length() - 1
    if capacity > old.capacity:
        # The added wrapper is publicly determined, including the old root.
        virtual = Wire(width, batch, 0, height + 1, old.cut - 1, (),
                       (root, empty(width, batch, old.capacity, height)))
        root, height = virtual.root(), height + 1
        work.virtual_parents += 1

    def walk(expected, lo, level, incoming, incoming_slots):
        need(work.positions < len(openings))
        disclosure = openings[work.positions]
        need(type(disclosure) is Disclosure and type(disclosure.slot_order) is tuple)
        body = disclosure.body
        work.positions += 1
        empty_hash = empty(width, batch, lo, level)
        if body is None:
            need(expected == empty_hash)
            need(not disclosure.slot_order)
            previous, pending = -1, ()
            children = (() if not level else
                        (empty(width, batch, lo, level - 1),
                         empty(width, batch, lo + (1 << (level - 1)), level - 1)))
        else:
            need(type(body) is Wire and expected != empty_hash)
            need((body.width, body.batch, body.lo, body.height) ==
                 (width, batch, lo, level))
            need(body.root() == expected)
            work.old_bodies += 1
            need(0 <= body.last < old.cut and len(body.pairs) <= 2 * batch)
            need(all(type(s) is int and type(r) is int and
                     lo <= s < lo + (1 << level) and s < old.slots and
                     0 <= r <= body.last for s, r in body.pairs))
            need(all(x[1] < y[1] for x, y in zip(body.pairs, body.pairs[1:])))
            need(len(body.children) == (2 if level else 0))
            need(level > 0 or not body.pairs)
            previous, pending, children = body.last, body.pairs, body.children
        need(len(disclosure.slot_order) == len(pending))
        old_rows = [Entry(s, r) for s, r in pending]
        old_slots, seen = [], [False] * len(pending)
        for index in disclosure.slot_order:
            need(type(index) is int and 0 <= index < len(pending) and not seen[index])
            seen[index] = True
            entry = old_rows[index]
            need(not old_slots or old_slots[-1].slot < entry.slot)
            old_slots.append(entry)
        work.helper_indices += len(disclosure.slot_order)
        need(1 <= len(incoming) <= batch)
        need(all(lo <= p.slot < lo + (1 << level) and 0 <= p.row <= old.cut
                 for p in incoming))
        need(all(x.row < y.row for x, y in zip(incoming, incoming[1:])))
        need(all(x.slot < y.slot for x, y in zip(incoming_slots, incoming_slots[1:])))
        high = max(previous, max(p.row for p in incoming))
        work.pairs_read += len(pending) + len(incoming)
        if level == 0:
            need(len(incoming) == 1 and incoming[0].slot == lo and previous < high)
            result = Wire(width, batch, lo, 0, high, (), ())
            work.scalar_visit_allowance += 16 * len(incoming)
        else:
            i = j = 0
            ordered = []
            while i < len(old_slots) and j < len(incoming_slots):
                x, y = old_slots[i], incoming_slots[j]
                if x.slot < y.slot:
                    ordered.append(x); i += 1
                elif x.slot > y.slot:
                    ordered.append(y); j += 1
                else:
                    need(x.row < y.row)
                    x.live = False
                    ordered.append(y); i += 1; j += 1
            ordered.extend(old_slots[i:]); ordered.extend(incoming_slots[j:])
            retained = [p for p in old_rows if p.live]
            merged, i, j = [], 0, 0
            while i < len(retained) and j < len(incoming):
                need(retained[i].row != incoming[j].row)
                if retained[i].row < incoming[j].row:
                    merged.append(retained[i]); i += 1
                else:
                    merged.append(incoming[j]); j += 1
            merged.extend(retained[i:]); merged.extend(incoming[j:])
            # A conservative allowance for the explicit bounded list passes,
            # not a count of Python instructions or a Boolean-circuit bound.
            work.scalar_visit_allowance += 16 * (len(pending) + len(incoming) + len(merged))
            need(len(ordered) <= 3 * batch)
            children = list(children)
            if len(ordered) > 2 * batch:
                middle = lo + (1 << (level - 1))
                left = sum(p.slot < middle for p in ordered)
                side = 0 if left >= len(ordered) - left else 1
                moved = ordered[:batch] if side == 0 else ordered[-batch:]
                for entry in moved:
                    entry.selected = True
                moved_rows = [p for p in merged if p.selected]
                merged = [p for p in merged if not p.selected]
                for entry in moved:
                    entry.selected = False
                work.forwards += 1
                children[side] = walk(children[side], middle if side else lo,
                                      level - 1, moved_rows, moved)
            result = Wire(width, batch, lo, level, high,
                          tuple((p.slot, p.row) for p in merged),
                          tuple(children))
        work.rebuilt_bodies += 1
        return result.root()

    entry = Entry(slot, old.cut)
    recovered = walk(root, 0, height, [entry], [entry])
    need(work.positions == len(openings) and recovered == new.root)
    need(work.positions == work.forwards + 1)
    return work


class TracedNet(Net):
    """Generate witnesses independently from the incremental net updater."""

    def __init__(self, arena, width, budget):
        super().__init__(arena, width, budget)
        self.trace = []

    def receive(self, handle, lo, height, rows, slots):
        if handle is None:
            self.trace.append(Disclosure(None))
        else:
            obj = self.arena.objects[handle]
            node = obj.data
            roots = (() if not height else tuple(
                self.body_root(obj.edges[2 + side], lo + side * (1 << (height - 1)),
                               height - 1) for side in (0, 1)))
            body = Wire(self.width, self.batch, lo, height, node.last,
                        tuple((p.slot, p.row) for p in node.rows), roots)
            positions = {id(p): i for i, p in enumerate(node.rows)}
            order = tuple(positions[id(p)] for p in node.slots)
            self.trace.append(Disclosure(body, order))
        return super().receive(handle, lo, height, rows, slots)


class Producer:
    def __init__(self, width=10, budget=80):
        self.arena = Arena()
        self.net = TracedNet(self.arena, width, budget)
        self.cut = self.slots = 0
        self.checkpoint = self.net.checkpoint(0, 0)
        self.total_positions = self.total_forwards = 0

    def step(self, slot):
        if not 0 <= slot <= self.slots or self.cut + 1 >= 1 << self.net.width:
            raise ValueError("profile or slot exhausted before mutation")
        before = self.arena.potential()
        old = self.checkpoint
        self.arena.root("old", old.handle)
        self.net.trace = []
        previous_flushes = self.net.flushes
        self.net.inject(slot, self.cut, "current")
        self.slots += int(slot == self.slots)
        self.cut += 1
        new = self.net.checkpoint(self.cut, self.slots)
        self.arena.root("committed", new.handle)
        self.arena.root("old", None)
        self.checkpoint = new
        trace = tuple(self.net.trace)
        forwards = self.net.flushes - previous_flushes
        assert len(trace) == 1 + forwards
        self.total_positions += len(trace)
        self.total_forwards += forwards
        assert self.total_positions == self.cut + self.net.flushes
        # Current controls and the latest committed body suffice for the next
        # update; the returned transcript owns its copied wire values only.
        self.arena.collect(self.arena.potential() - before)
        self.arena.audit()
        self.net.audit()
        return old, new, trace
