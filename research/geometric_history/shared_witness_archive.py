"""Shared historical data for COMPLETE semantic batch witnesses.

No old producer, dictionary snapshot, atomic Batch, or composed Transition is
retained. Reconstruction still reads the requested interval; this is neither
a succinct proof archive nor a fast old-query/production implementation.
"""

from bisect import bisect_left

from .batch_openings import Atom, Opaque, net_read, ordered_indices
from .buffered_anchors import Wire
from .buffered_transition import Disclosure
from .compose_batches import Transition, net_open_catalogue
from .counted_history import Row, branch_hash, empty_root, leaf_hash, require, split
from .semantic_batches import Batch, Update, verify_batch


class CompleteChronicle:
    """Aligned complete subtrees only; old nonperfect fringes are rebuilt."""

    def __init__(self, context, domain):
        self.context, self.domain = context, domain
        self.values, self.levels = [], []

    def append(self, value):
        self.values.append(value)
        root = leaf_hash(self.context, self.domain, value)
        height = 0
        while True:
            if height == len(self.levels):
                self.levels.append([])
            self.levels[height].append(root)
            if len(self.levels[height]) & 1:
                break
            left, right = self.levels[height][-2:]
            height += 1
            root = branch_hash(self.context, self.domain, 1 << height, left, right)

    def frontier(self, count):
        require(type(count) is int and 0 <= count <= len(self.values), 'chronicle count')
        start, out = 0, []
        for height in reversed(range(count.bit_length())):
            if count >> height & 1:
                out.append(self.levels[height][start >> height])
                start += 1 << height
        return tuple(out)

    def subtree(self, start, count):
        require(count > 0 and 0 <= start < start + count <= len(self.values),
                'chronicle subtree')
        if count & (count - 1) == 0:
            require(start % count == 0, 'unaligned complete subtree')
            return self.levels[count.bit_length() - 1][start // count]
        at = split(count)
        return branch_hash(self.context, self.domain, count,
                           self.subtree(start, at), self.subtree(start + at, count - at))

    def root(self, count):
        require(type(count) is int and 0 <= count <= len(self.values), 'chronicle count')
        return self.subtree(0, count) if count else empty_root(self.context, self.domain)

    def opening(self, count, indices):
        require(type(count) is int and 0 <= count <= len(self.values), 'chronicle count')
        ordered_indices(indices, count)
        out = []

        def walk(start, size, low, high):
            if low == high:
                out.append(Opaque(self.subtree(start, size)))
            elif size == 1:
                require(high == low + 1 and indices[low] == start, 'chronicle leaf')
                out.append(Atom(self.values[start]))
            else:
                at = split(size)
                pivot = bisect_left(indices, start + at, low, high)
                walk(start, at, low, pivot)
                walk(start + at, size - at, pivot, high)

        if indices:
            walk(0, count, 0, len(indices))
        return tuple(out)


class WitnessArchive:
    def __init__(self, genesis):
        row = Row(0, 'genesis', 0, -2, 0, None, -1, 0, '', '', '')
        net = genesis.net
        body = Wire(net.width, net.batch, 0, 0, 0, (), ())
        require(net.handle is None and net.cut == net.slots == net.capacity == 1
                and net.width >= 4 and net.batch > 0 and net.root == body.root()
                and genesis.raw_count == 0
                and genesis.raw_root == empty_root(genesis.context, 'raw')
                and genesis.row_root == leaf_hash(genesis.context, 'row', row),
                'noncanonical archive genesis')
        self.boundaries = [genesis]
        self.raw = CompleteChronicle(genesis.context, 'raw')
        self.rows = CompleteChronicle(genesis.context, 'row')
        self.rows.append(row)
        self.parents, self.updates = [None], []
        self.net_bodies = {body.root(): Disclosure(body)}
        self.forwards = self.wrappers = 0

    def intern(self, disclosure):
        if disclosure.body is None:
            return Disclosure(None)
        root = disclosure.body.root()
        require(root not in self.net_bodies or self.net_bodies[root] == disclosure,
                'conflicting interned body')
        if root not in self.net_bodies:
            self.net_bodies[root] = disclosure
        return self.net_bodies[root]

    def ingest(self, transition):
        require(type(transition) is Transition and transition.old == self.boundaries[-1],
                'archive endpoint discontinuity')
        rows, work = verify_batch(transition.old, transition.new,
                                  transition.records, transition.packet)
        # Invalid external packets fail complete verification before mutation.
        for item in transition.packet.old_net:
            self.intern(item)
        net = transition.old.net
        for update in transition.packet.updates:
            self.updates.append(Update(update.new, tuple(self.intern(x) for x in update.proof)))
            self.wrappers += int(update.new.capacity > net.capacity)
            net = update.new
        for i, row in enumerate(rows):
            if row.kind == 'event' and row.slot == len(self.parents):
                require(i + 1 < len(rows), 'missing birth repair')
                predecessor = rows[i + 1]
                require(predecessor.kind == 'repair' and predecessor.successor == row.key
                        and 0 <= predecessor.slot < row.slot, 'birth predecessor')
                self.parents.append(predecessor.slot)
            self.rows.append(row)
        for raw in transition.records:
            self.raw.append(raw.hex())
        self.forwards += work['forwards']
        self.boundaries.append(transition.new)
        require(self.rows.root(len(self.rows.values)) == transition.new.row_root
                and self.raw.root(len(self.raw.values)) == transition.new.raw_root
                and len(self.parents) == transition.new.net.slots, 'archive append mismatch')
        return work

    def interval(self, first, last):
        require(type(first) is int and type(last) is int
                and 0 <= first <= last < len(self.boundaries), 'archive boundary range')
        old, new = self.boundaries[first], self.boundaries[last]
        if old.raw_count == new.raw_count:
            require(old == new, 'nonidentity empty interval')
            return Transition(old, new, (), Batch()), dict(ancestor_steps=0, rows=0)
        start, stop = old.net.slots, new.net.slots
        ancestors = []
        for slot in range(start, stop):
            parent = self.parents[slot]
            require(type(parent) is int and 0 <= parent < slot, 'invalid birth parent')
            ancestors.append(parent if parent < start else ancestors[parent - start])
        slot_by_key = {}
        generated = self.rows.values[old.net.cut:new.net.cut]
        for row in generated:
            if row.kind == 'event':
                require(row.key not in slot_by_key or slot_by_key[row.key] == row.slot,
                        'inconsistent historical slot')
                slot_by_key[row.key] = row.slot
        hints = tuple(s if s < start else ancestors[s - start]
                      for key, s in sorted(slot_by_key.items()))
        slots = tuple(sorted(set(hints)))
        old_net = net_open_catalogue(old.net, slots, self.net_bodies)
        positions, _ = net_read(old.net, slots, old_net)
        require(all(type(p) is int for p in positions), 'missing archived old slot')
        indices = tuple(sorted(set(positions)))
        old_rows = self.rows.opening(old.net.cut, indices)
        packet = Batch(hints, old_net, old_rows, self.raw.frontier(old.raw_count),
                       self.rows.frontier(old.net.cut),
                       tuple(self.updates[old.net.cut - 1:new.net.cut - 1]))
        records = tuple(bytes.fromhex(x) for x in self.raw.values[old.raw_count:new.raw_count])
        return Transition(old, new, records, packet), dict(ancestor_steps=stop - start,
                                                          rows=len(generated),
                                                          old_slots=len(slots))
