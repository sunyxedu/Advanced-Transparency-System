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

    def walk(expected, lo, level, incoming):
        need(work.positions < len(openings))
        body = openings[work.positions]
        work.positions += 1
        empty_hash = empty(width, batch, lo, level)
        if body is None:
            need(expected == empty_hash)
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
            need(len({s for s, _ in body.pairs}) == len(body.pairs))
            need(len(body.children) == (2 if level else 0))
            need(level > 0 or not body.pairs)
            previous, pending, children = body.last, body.pairs, body.children
        need(1 <= len(incoming) <= batch)
        need(all(lo <= s < lo + (1 << level) and 0 <= r <= old.cut
                 for s, r in incoming))
        need(all(x[1] < y[1] for x, y in zip(incoming, incoming[1:])))
        need(len({s for s, _ in incoming}) == len(incoming))
        high = max(previous, max(r for _, r in incoming))
        work.pairs_read += len(pending) + len(incoming)
        if level == 0:
            need(len(incoming) == 1 and incoming[0][0] == lo and previous < high)
            result = Wire(width, batch, lo, 0, high, (), ())
        else:
            by_slot = dict(pending)
            for key, row in incoming:
                need(key not in by_slot or by_slot[key] < row)
                by_slot[key] = row
            ordered = sorted(by_slot.items())
            need(len(ordered) <= 3 * batch)
            children = list(children)
            if len(ordered) > 2 * batch:
                middle = lo + (1 << (level - 1))
                left = sum(s < middle for s, _ in ordered)
                side = 0 if left >= len(ordered) - left else 1
                moved = ordered[:batch] if side == 0 else ordered[-batch:]
                for key, _ in moved:
                    del by_slot[key]
                work.forwards += 1
                children[side] = walk(children[side], middle if side else lo,
                                      level - 1, sorted(moved, key=lambda x: x[1]))
            result = Wire(width, batch, lo, level, high,
                          tuple(sorted(by_slot.items(), key=lambda x: x[1])),
                          tuple(children))
        work.rebuilt_bodies += 1
        return result.root()

    recovered = walk(root, 0, height, [(slot, old.cut)])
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
            self.trace.append(None)
        else:
            obj = self.arena.objects[handle]
            node = obj.data
            roots = (() if not height else tuple(
                self.body_root(obj.edges[2 + side], lo + side * (1 << (height - 1)),
                               height - 1) for side in (0, 1)))
            self.trace.append(Wire(self.width, self.batch, lo, height, node.last,
                                   tuple((p.slot, p.row) for p in node.rows), roots))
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
