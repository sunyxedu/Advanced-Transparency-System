"""Lazy replay of the exact buffered net from a pinned immutable snapshot.

Only controls touched by replay are materialized. Existing source/semantic
verification and certificate publication are separate obligations.
"""

from .buffered_anchors import Control, Net, Pair, Wire
from .buffered_transition import Disclosure
from .counted_history import require


class LazyNet(Net):
    def __init__(self, arena, checkpoint):
        super().__init__(arena, checkpoint.width, 4 * checkpoint.width * checkpoint.batch)
        self.capacity = checkpoint.capacity
        self.parents, self.trace = [], []
        self.loaded_controls = self.loaded_pairs = self.helper_sort_items = 0
        self.current = self.load(checkpoint.handle)

    def load(self, body_handle):
        obj = self.arena.objects[body_handle]
        body = obj.data
        require(type(body) is Wire and body.width == self.width and body.batch == self.batch,
                'snapshot body profile')
        handle = self.new_control(body.lo, body.height)
        node = self.arena.objects[handle].data
        node.last = body.last
        node.rows = [Pair(s, r) for s, r in body.pairs]
        node.slots = sorted(node.rows, key=lambda p: p.slot)
        for side, child in enumerate(obj.edges):
            self.arena.edge(handle, 2 + side, child)
        self.arena.edge(handle, 4, body_handle)
        self.loaded_controls += 1
        self.loaded_pairs += len(body.pairs)
        return handle

    def receive(self, handle, lo, height, rows, slots):
        if handle is None and self.parents:
            parent = self.arena.objects[self.parents[-1]]
            side = int(lo != parent.data.lo)
            frozen = parent.edges[2 + side]
            if frozen is not None:
                handle = self.load(frozen)
        if handle is None:
            self.trace.append(Disclosure(None))
            handle = self.new_control(lo, height)
        else:
            obj = self.arena.objects[handle]
            node = obj.data
            children = (() if not height else tuple(
                self.body_root(obj.edges[2 + side], lo + side * (1 << (height - 1)), height - 1)
                for side in (0, 1)))
            body = Wire(self.width, self.batch, lo, height, node.last,
                        tuple((p.slot, p.row) for p in node.rows), children)
            order = tuple(sorted(range(len(node.rows)), key=lambda i: node.rows[i].slot))
            self.helper_sort_items += len(order)
            self.trace.append(Disclosure(body, order))
        self.parents.append(handle)
        try:
            return super().receive(handle, lo, height, rows, slots)
        finally:
            assert self.parents.pop() == handle

    def audit_lazy(self):
        """Diagnostic only: unlike an eager net, unloaded children are legal."""
        todo = [self.current]
        while todo:
            handle = todo.pop()
            obj = self.arena.objects[handle]
            assert type(obj.data) is Control
            if obj.edges[4] is not None:
                assert self.arena.objects[obj.edges[4]].edges == (obj.edges[2:4] if obj.data.height else [])
            for side, child in enumerate(obj.edges[:2]):
                if child is not None:
                    assert self.arena.objects[child].edges[4] == obj.edges[2 + side]
                    todo.append(child)
                elif obj.edges[2 + side] is not None:
                    frozen = self.arena.objects[obj.edges[2 + side]].data
                    assert type(frozen) is Wire and frozen.height == obj.data.height - 1
        versions = set()
        for handle in self.arena.reachable([self.current]):
            body = self.arena.objects[handle].data
            if type(body) is Wire:
                assert (body.lo, body.height) not in versions
                versions.add((body.lo, body.height))


class Replay:
    def __init__(self, arena, checkpoint, name='snapshot-replay'):
        require(name not in arena.roots, 'replay name already pinned')
        require(checkpoint.handle in arena.objects, 'snapshot is not retained')
        body = arena.objects[checkpoint.handle].data
        require(type(body) is Wire and body.root() == checkpoint.root
                and (body.width, body.batch, body.lo, body.height) ==
                (checkpoint.width, checkpoint.batch, 0, checkpoint.capacity.bit_length() - 1),
                'snapshot checkpoint binding')
        before = arena.potential()
        self.arena, self.name, self.closed = arena, name, False
        self.net = LazyNet(arena, checkpoint)
        self.checkpoint = checkpoint
        self.cut, self.slots, self.steps = checkpoint.cut, checkpoint.slots, 0
        arena.root(name, self.net.current)
        arena.collect(arena.potential() - before)

    def step(self, slot):
        require(not self.closed, 'closed snapshot replay')
        require(type(slot) is int and 0 <= slot <= self.slots
                and self.cut + 1 < 1 << self.net.width, 'replay profile or slot')
        before, old = self.arena.potential(), self.checkpoint
        self.net.trace = []
        self.net.inject(slot, self.cut, self.name)
        self.slots += int(slot == self.slots)
        self.cut += 1
        self.steps += 1
        self.checkpoint = self.net.checkpoint(self.cut, self.slots)
        proof = tuple(self.net.trace)
        self.arena.collect(self.arena.potential() - before)
        return old, self.checkpoint, proof

    def close(self):
        require(not self.closed, 'closed snapshot replay')
        before = self.arena.potential()
        self.arena.root(self.name, None)
        self.net.trace = []
        self.arena.collect(self.arena.potential() - before)
        self.closed = True


def path_union_bound(capacity, changes):
    require(type(capacity) is int and capacity > 0 and capacity & (capacity - 1) == 0
            and type(changes) is int and changes >= 0, 'path union bound parameters')
    return sum(min(changes, 1 << depth) for depth in range(capacity.bit_length()))
