"""Issue delayed current-head roots with one untouched complement per block of releases."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

import birth_predecessors
from lifetime_transpose import EMPTY, History, Native, Ref, verify, word
from packed_digit_runs import require


def label(key):
    return sha256(b'BLkey001' + key).digest()


@dataclass(frozen=True, slots=True)
class Row:
    key: bytes
    head: bytes
    following: bytes

    def digest(self):
        require((word(self.key) and word(self.head)) or self.key == self.head == b'',
                'malformed key or sentinel')
        require(self.following == b'' or (word(self.following) and self.key < self.following),
                'invalid successor')
        return sha256(b'BLrow001' + bytes([len(self.head)]) + self.head + self.following).digest()


@dataclass(slots=True, eq=False)
class Slot:
    node: int | None
    left: object = None
    right: object = None


def handle(slot):
    return slot.node if slot else 0


class Slots:
    def __init__(self, native=None):
        self.native = Native() if native is None else native
        self.capacity = 1
        self.full = None

    def materialize(self, slot):
        if slot is None:
            return 0
        if slot.node is None:
            left = self.materialize(slot.left)
            right = self.materialize(slot.right)
            slot.node = self.native.merge(left, right)
        return slot.node

    def grow(self, count):
        while self.capacity < count:
            if self.full:
                self.full = Slot(self.full.node, self.full, None)
            self.capacity *= 2

    def replace(self, root, replacements):
        ids = sorted(replacements)

        def edit(slot, start, width, lo, hi):
            if lo == hi:
                return slot
            if width == 1:
                return replacements[start]
            split = start + width // 2
            mid = bisect_left(ids, split, lo, hi)
            left = edit(slot.left if slot else None, start, width // 2, lo, mid)
            right = edit(slot.right if slot else None, split, width // 2, mid, hi)
            return Slot(None, left, right) if left or right else None

        return edit(root, 0, self.capacity, 0, len(ids))

    def leaf(self, row):
        return Slot(self.native.leaf(label(row.key), row.digest()))

    def point(self, root, capacity, index):
        node = root
        rank = 0
        while capacity > 1:
            require(node is not None, 'slot absent from complement')
            capacity //= 2
            if index < capacity:
                node = node.left
            else:
                rank += self.native.refs[handle(node.left)].count
                index -= capacity
                node = node.right
        require(node is not None, 'absent terminal')
        return self.native.at(root.node, rank)


@dataclass(frozen=True, slots=True)
class Block:
    first: int
    capacity: int
    exterior: Slot | None
    local: History | None


class Publisher:
    def __init__(self, window, *, stable=False, eager=False, native=None, method="sqrt"):
        require(type(window) is int and window > 0, 'invalid release window')
        require(method in ("sqrt", "dyadic", "alon", "linear", "linear-density"), "unknown lifetime compiler")
        self.method = method
        self.window = window
        self.stable = stable
        self.eager = eager
        self.clock = 0
        self.birth_index = None
        self.slot = {b'': 0}
        self.by_label = {label(b''): b''}
        sentinel = Row(b'', b'', b'')
        self.observations = {b'': [(0, sentinel)]}
        self.sealed = {b'': sentinel}
        self.slots = Slots(native)
        self.slots.full = self.slots.leaf(sentinel)
        self.pending = []
        self.roots = [self.slots.native.refs[self.slots.full.node]]
        self.blocks = [Block(0, 1, self.slots.full, None)]
        self.by_date = [0]
        self.local_joins = 0
        self.top_joins = 0
        self.separate_joins = 0

    def append(self, edits):
        """Consume one full source release. A block cannot examine a later call."""
        require(all(word(key) and word(head) for key, head in edits.items()), 'malformed source head')
        self.clock += 1
        now = self.clock
        changed = {}
        for key in sorted(edits):
            if key not in self.slot:
                lower = birth_predecessors.at(self.birth_index, key, now) or b''
                old = changed.get(lower) or self.observations[lower][-1][1]
                changed[lower] = Row(lower, old.head, key)
                following = old.following
                self.birth_index = birth_predecessors.insert(self.birth_index, key, now)
                self.slot[key] = len(self.slot)
                self.by_label[label(key)] = key
                self.observations[key] = []
            else:
                following = (changed.get(key) or self.observations[key][-1][1]).following
            changed[key] = Row(key, edits[key], following)
        for key, row in changed.items():
            self.observations[key].append((now, row))
        self.pending.append(changed)
        if self.stable or len(self.pending) == self.window:
            self.flush()

    def plan(self, frames):
        size = len(frames)
        self.slots.grow(len(self.slot))
        changes = defaultdict(list)
        for t, frame in enumerate(frames):
            for key, row in frame.items():
                changes[key].append((t, row))
        updated = {self.slot[k]: self.slots.leaf(versions[-1][1]) for k, versions in changes.items()}
        full = self.slots.replace(self.slots.full, updated)
        if self.eager:
            self.slots.materialize(full)
        if size == 1 or not updated:
            outer, local = full, None
            next_roots = [self.slots.materialize(full)] * size
        else:
            outer = self.slots.replace(self.slots.full, dict.fromkeys(updated))
            spans = []
            for key, versions in changes.items():
                if versions[0][0] and key in self.sealed:
                    versions.insert(0, (0, self.sealed[key]))
                for i, (start, row) in enumerate(versions):
                    end = versions[i + 1][0] if i + 1 < len(versions) else size
                    spans.append((start, end, label(key), row.digest()))
            native = self.slots.native
            selected = self.method
            if selected == 'linear-density':
                from linear_lifetime_archive import micro_width
                if micro_width(size,len(spans),True)==1:
                    selected = 'four'
            if selected in ('linear','linear-density'):
                from linear_lifetime_archive import LinearHistory, paired
                local = LinearHistory(size, spans, density_aware=self.method=='linear-density')
                self.local_joins += local.joins
                outside = native.refs[self.slots.materialize(outer)]
                next_roots = [paired(outside, inside) for inside in local.roots]
                top = sum(bool(outside.count and inside.count) for inside in local.roots)
                self.top_joins += top
                self.separate_joins += local.joins + top
            else:
                before = len(native.pairs)
                local = History(size, spans, method=selected, native=native, build_births=False)
                self.local_joins += len(native.pairs) - before
                complement = self.slots.materialize(outer)
                before = len(native.pairs)
                next_roots = [native.merge(complement, node) for node in local.current]
                self.top_joins += len(native.pairs) - before
        return full, outer, local, next_roots

    def install(self, plan):
        full, outer, local, ids = plan
        self.by_date.extend([len(self.blocks)] * len(ids))
        self.blocks.append(Block(len(self.roots), self.slots.capacity, outer, local))
        self.roots.extend(i if isinstance(i, Ref) else self.slots.native.refs[i] for i in ids)
        self.slots.full = full

    def flush(self):
        if not self.pending:
            return
        self.install(self.plan(self.pending))
        for frame in self.pending:
            self.sealed.update(frame)
        self.pending.clear()

    def open(self, t, query):
        require(type(t) is int and 0 <= t < len(self.roots) and word(query), 'unknown release or key')
        key = birth_predecessors.at(self.birth_index, query, t) or b''
        versions = self.observations[key]
        at = bisect_right(versions, t, key=lambda pair: pair[0]) - 1
        row = versions[at][1]
        block = self.blocks[self.by_date[t]]
        local = block.local
        partial = local.open(t - block.first, label(key)) if local else None
        if partial:
            _, _, path = partial
            if block.exterior:
                sibling = self.slots.native.refs[block.exterior.node]
                path += ((True, sibling),)
        else:
            _, _, path = self.slots.point(block.exterior, block.capacity, self.slot[key])
            sibling = local.roots[t - block.first] if local else EMPTY
            if sibling.count:
                path += ((False, sibling),)
        return row, path

    @property
    def joins(self):
        return len(self.slots.native.pairs) + self.separate_joins


def answer(root, query, evidence):
    require(word(query), 'invalid query')
    row, path = evidence
    key = label(row.key)
    verify(root, key, (key, row.digest(), path))
    if row.key == query:
        return row.head
    require(row.key < query and (not row.following or query < row.following),
            'authenticated key gap does not contain the query')
    return None
