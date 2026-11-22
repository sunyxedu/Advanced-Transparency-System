"""Publish each record while incrementally converting a closed MMB block to an RFC prefix."""

from dataclasses import dataclass
from heapq import merge

from banded_peak_log import Block, Layout, folded, visit
from ct_cold_disclosure import TreeHash
from linear_belt import Manager, Topology, common_cut
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
from vindex_history import digest, uint


def belt_block(start, node):
    if node.height is not None:
        return Block(start + node.start, node.count)
    left, right = node.children
    return Block.join(belt_block(start, left), belt_block(start, right))


def belt_at(start, length):
    return belt_block(start, Topology(length).root)


@dataclass(frozen=True)
class BufferedLayout:
    capacity: int | None = None

    def __post_init__(self):
        require(self.capacity is None or uint(self.capacity) and self.capacity >= 2,
                "invalid buffered log capacity")

    def width_at(self, position):
        """Block containing the next zero-based position. Each change occurs at a full-block boundary."""
        scale = position if self.capacity is None else self.capacity
        return 1 << (max(2, scale.bit_length()) - 1).bit_length()

    @property
    def width(self):
        return self.width_at(0)

    def partition(self, size):
        require(uint(size) and (self.capacity is None or size <= self.capacity), "head outside horizon")
        remainder = size % self.width_at(size)
        active_start = size - remainder
        frozen_width = self.width_at(active_start - 1) if active_start else 0
        return active_start - frozen_width, frozen_width, remainder

    def tree(self, size):
        prefix, frozen_width, remainder = self.partition(size)
        parts = []
        if prefix:
            parts.append(Layout().tree(prefix))
        if frozen_width:
            parts.append(belt_at(prefix, frozen_width))
        if remainder:
            parts.append(belt_at(prefix + frozen_width, remainder))
        return folded(parts, Block.join, forward=True)


def perfect_blocks(node):
    if node is not None:
        if node.left is None:
            yield node
        else:
            yield from perfect_blocks(node.left)
            yield from perfect_blocks(node.right)


def common_parts(old, new):
    def ends(node):
        return (part.start + part.size for part in perfect_blocks(node))

    parts, start = [], 0
    for end in merge(ends(old), ends(new)):
        for width in aligned_widths(start, end):
            parts.append((start, width))
            start += width
    return parts


def verify_shared(old_layout, old_size, old_root, new_layout, new_size, new_root, proof):
    require(uint(old_size) and uint(new_size) and old_size <= new_size and digest(old_root)
            and digest(new_root) and type(proof) is tuple, "invalid historical link")
    old, new = old_layout.tree(old_size), new_layout.tree(new_size)
    if old_size == new_size and old_layout == new_layout:
        require(not proof and old_root == new_root and (old_size or old_root == TreeHash.empty),
                "incorrect equal-size link")
        return
    parts = common_parts(old, new)
    require(len(proof) == len(parts) and all(map(digest, proof)), "wrong shared interval cover")

    def root(tree):
        cursor = 0

        def close(node):
            nonlocal cursor
            if parts[cursor] == (node.start, node.size) and node.left is None:
                cursor += 1
                return proof[cursor - 1]
            left, right = node.children()
            return TreeHash.join(close(left), close(right))

        return close(tree) if tree is not None else TreeHash.empty

    require(root(old) == old_root and root(new) == new_root, "different original prefixes")


def active_cut(start, old_length, new_length):
    new = Topology(new_length)
    if not old_length:
        return [belt_block(start, new.root)]
    return [belt_block(start, item) for item in common_cut(Topology(old_length), new)]


def verify_monitor(layout, old_size, old_root, new_size, new_root, proof):
    old_prefix, frozen, old_tail = layout.partition(old_size)
    new_prefix, new_frozen, new_tail = layout.partition(new_size)
    require(old_size <= new_size and digest(old_root) and digest(new_root) and type(proof) is tuple,
            "invalid monitor link")
    if old_size == new_size or (old_prefix, frozen) != (new_prefix, new_frozen):
        return verify_shared(layout, old_size, old_root, layout, new_size, new_root, proof)
    start = old_prefix + frozen
    pieces = active_cut(start, old_tail, new_tail)
    require(len(proof) == bool(start) + len(pieces) and all(map(digest, proof)), "wrong active belt link")
    anchor = proof[0] if start else None
    values = proof[bool(start):]

    def root(length):
        if not length:
            return anchor if start else TreeHash.empty
        cursor = 0

        def close(node):
            nonlocal cursor
            piece = pieces[cursor]
            if (node.start, node.size) == (piece.start, piece.size):
                cursor += 1
                return values[cursor - 1]
            left, right = node.children()
            return TreeHash.join(close(left), close(right))

        tail = close(belt_at(start, length))
        return TreeHash.join(anchor, tail) if start else tail

    require(root(old_tail) == old_root and root(new_tail) == new_root, "incorrect active belt extension")


class BufferedLog:
    # Each block costs B leaf visits, <=B-1+log N carries and <=log N peak visits.
    STEPS = 6

    def __init__(self, layout, *, domain=TreeHash):
        self.layout, self.domain = layout, domain
        self.leaves, self.internal, self.frontier = [], {}, []
        self.active = Manager(domain, False, layout.width)
        self.job = self.frozen = self.prefix = self.ready = None
        self.root = domain.empty

    def _consolidate(self, start, stop):
        for pos in range(start, stop):
            first, width, node = pos, 1, self.leaves[pos]
            yield
            while self.frontier and self.frontier[-1][0] == width:
                left = self.frontier.pop()[1]
                first -= width
                width *= 2
                node = self.domain.join(left, node)
                self.internal[first, width] = node
                yield
            self.frontier.append((width, node))
        value = None
        for _, node in reversed(self.frontier):
            value = node if value is None else self.domain.join(node, value)
            yield
        self.ready = value

    def append(self, raw):
        capacity = (1 << 64) - 1 if self.layout.capacity is None else self.layout.capacity
        require(type(raw) is bytes and len(self.leaves) < capacity, "invalid append")
        if self.job is not None:
            for _ in range(self.STEPS):
                if next(self.job, False) is False:
                    self.job = None
                    break
        leaf = self.domain.leaf(raw)
        self.active.append_leaf(leaf)
        self.leaves.append(leaf)
        if self.active.count == self.active.limit:
            require(self.job is None and (self.frozen is None or self.ready is not None),
                    "prefix conversion exceeded its release deadline")
            self.prefix, self.ready = self.ready, None
            self.frozen = self.active.root
            stop = len(self.leaves)
            self.job = self._consolidate(stop - self.active.limit, stop)
            self.active = Manager(self.domain, False, self.layout.width_at(stop))
        parts = [v for v in (self.prefix, self.frozen) if v is not None]
        if self.active.count:
            parts.append(self.active.root)
        self.root = folded(parts, self.domain.join, forward=True)
        return self.root

    def _subroot(self, node):
        if node.size == 1:
            return self.leaves[node.start]
        if node.left is None:
            cached = self.internal.get((node.start, node.size))
            if cached is not None:
                return cached
        left, right = node.children()
        return self.domain.join(self._subroot(left), self._subroot(right))

    def prove_batch(self, size, indices):
        require(uint(size) and size <= len(self.leaves), "unknown historical size")
        siblings = []
        visit(self.layout, size, indices, lambda node: siblings.append(self._subroot(node)),
              lambda _: None, lambda _left, _right: None)
        return tuple(siblings)

    def link(self, old_layout, old_size, new_layout, new_size):
        require(uint(old_size) and uint(new_size) and old_size <= new_size <= len(self.leaves),
                "unavailable historical prefix")
        old, new = old_layout.tree(old_size), new_layout.tree(new_size)
        if old_layout == new_layout and old_size == new_size:
            return ()
        return tuple(self._subroot(Block(start, width)) for start, width in common_parts(old, new))

    def monitor_link(self, old_size, new_size):
        require(uint(old_size) and uint(new_size) and old_size <= new_size <= len(self.leaves),
                "unavailable monitor head")
        prefix, frozen, old_tail = self.layout.partition(old_size)
        new_prefix, new_frozen, new_tail = self.layout.partition(new_size)
        if old_size == new_size or (prefix, frozen) != (new_prefix, new_frozen):
            return self.link(self.layout, old_size, self.layout, new_size)
        start = prefix + frozen
        nodes = [self.layout.tree(start)] if start else []
        nodes.extend(active_cut(start, old_tail, new_tail))
        return tuple(self._subroot(node) for node in nodes)
