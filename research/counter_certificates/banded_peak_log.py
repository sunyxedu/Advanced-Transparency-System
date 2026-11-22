"""Ordered hash log with public height bands, historical batch openings and cross-format prefix proofs."""

from dataclasses import dataclass
from functools import cached_property
from itertools import groupby

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_source_batch import aligned_widths, push_aligned
from vindex_history import digest, uint


def folded(items, join, *, forward=False):
    result = None
    for item in (items if forward else reversed(items)):
        if result is None:
            result = item
        elif forward:
            result = join(result, item)
        else:
            result = join(item, result)
    return result


@dataclass(frozen=True)
class Layout:
    """The verifier and publisher agree on this layout and the original tree size."""

    starts: tuple = (0,)
    forward: bool = False

    def __post_init__(self):
        require(type(self.starts) is tuple and self.starts and self.starts[0] == 0
                and all(type(h) is int and 0 <= h < 64 for h in self.starts)
                and all(x < y for x, y in zip(self.starts, self.starts[1:]))
                and type(self.forward) is bool, "invalid public peak layout")

    @classmethod
    def growing(cls, *, forward=False):
        starts = [0, 4]
        while (next_start := starts[-1] + (1 << (starts[-1] // 2))) < 64:
            starts.append(next_start)
        return cls(tuple(starts), forward)

    @cached_property
    def by_height(self):
        band, lookup = 0, []
        for height in range(64):
            if band + 1 < len(self.starts) and height == self.starts[band + 1]:
                band += 1
            lookup.append(band)
        return tuple(lookup)

    def assemble(self, peaks, join):
        """Peaks are ordered oldest first as (power-of-two width, payload)."""
        groups = []
        for _, items in groupby(peaks, key=lambda item: self.by_height[item[0].bit_length() - 1]):
            groups.append(folded([item for _, item in items], join))
        return folded(groups, join, forward=self.forward)

    def tree(self, size):
        return shape(self, size)


@dataclass(frozen=True, slots=True)
class Block:
    start: int
    size: int
    left: object = None
    right: object = None

    @staticmethod
    def join(left, right):
        return Block(left.start, left.size + right.size, left, right)

    def children(self):
        if self.left is not None:
            return self.left, self.right
        half = self.size // 2
        return Block(self.start, half), Block(self.start + half, half)


def shape(layout, size):
    require(uint(size), "invalid head size")
    offset = 0
    peaks = []
    for width in aligned_widths(0, size):
        peaks.append((width, Block(offset, width)))
        offset += width
    return layout.assemble(peaks, Block.join)


def visit(layout, size, indices, opaque, inside, join):
    require(uint(size) and type(indices) is tuple and indices
            and all(uint(i) and i < size for i in indices)
            and all(i < j for i, j in zip(indices, indices[1:])), "invalid batch positions")
    cursor = 0

    def walk(node):
        nonlocal cursor
        if cursor == len(indices) or indices[cursor] >= node.start + node.size:
            return opaque(node)
        if node.size == 1:
            cursor += 1
            return inside(node.start)
        left, right = node.children()
        return join(walk(left), walk(right))

    return walk(layout.tree(size))


def verify_batch(layout, size, root, indices, records, siblings):
    require(digest(root) and type(records) is tuple and type(indices) is tuple
            and len(records) == len(indices) and all(type(raw) is bytes for raw in records)
            and type(siblings) is tuple and all(map(digest, siblings)), "invalid batch opening")
    evidence, values = iter(siblings), iter(records)

    def opaque(_):
        value = next(evidence, None)
        require(value is not None, "missing batch sibling")
        return value

    actual = visit(layout, size, indices, opaque, lambda _: TreeHash.leaf(next(values)), TreeHash.join)
    require(next(evidence, None) is None and actual == root, "incorrect historical batch root")


def verify_link(old_layout, old_size, old_root, new_layout, new_size, new_root, proof):
    """A common compact range authenticates both roots, including a pinned RFC head."""
    require(uint(old_size) and uint(new_size) and old_size <= new_size
            and digest(old_root) and digest(new_root) and type(proof) is tuple
            and all(map(digest, proof)), "invalid prefix link")
    if old_layout == new_layout and old_size == new_size:
        require(not proof and old_root == new_root and (old_size or old_root == TreeHash.empty),
                "incorrect identity link")
        return
    old = aligned_widths(0, old_size)
    update = aligned_widths(old_size, new_size)
    require(len(proof) == len(old) + len(update), "wrong compact range length")
    stack = list(zip(old, proof[:len(old)], strict=True))
    require((old_layout.assemble(stack, TreeHash.join) or TreeHash.empty) == old_root, "incorrect old prefix")
    for width, value in zip(update, proof[len(old):], strict=True):
        push_aligned(stack, width, value)
    require((new_layout.assemble(stack, TreeHash.join) or TreeHash.empty) == new_root, "incorrect extended prefix")


class Log:
    def __init__(self, layout, *, domain=TreeHash):
        self.layout, self.domain = layout, domain
        self.tree = Directory(domain, True)
        self.groups, self.prefixes = [], []
        self.root = domain.empty

    def append(self, raw):
        require(type(raw) is bytes and self.tree.count < (1 << 64) - 1, "invalid record or log size")
        self.tree.append_leaf(self.domain.leaf(raw))
        size = self.tree.count
        height = (size & -size).bit_length() - 1
        band = self.layout.by_height[height]
        while len(self.groups) <= band:
            self.groups.append(None)
            self.prefixes.append(None)
        stop = size.bit_length()
        if band + 1 < len(self.layout.starts):
            stop = min(stop, self.layout.starts[band + 1])
        # All peaks strictly below the carry are now empty.
        nodes = [self.tree.peaks[h] for h in reversed(range(height, stop)) if size & (1 << h)]
        group = folded(nodes, self.domain.join)
        self.groups[band] = group
        for i in range(band):
            self.groups[i] = None
        if self.layout.forward:
            older = self.prefixes[band + 1] if band + 1 < len(self.groups) else None
            self.root = group if older is None else self.domain.join(older, group)
            for i in range(band + 1):
                self.prefixes[i] = self.root
        else:
            active = [node for node in reversed(self.groups) if node is not None]
            self.root = folded(active, self.domain.join)
        return self.root

    def _root(self, block):
        if block.left is None:
            return self.tree.layers[block.size.bit_length() - 1][block.start // block.size]
        return self.domain.join(self._root(block.left), self._root(block.right))

    def prove_batch(self, size, indices):
        require(uint(size) and size <= self.tree.count, "head outside retained log")
        siblings = []
        visit(self.layout, size, indices, lambda block: siblings.append(self._root(block)),
              lambda _: None, lambda _left, _right: None)
        return tuple(siblings)

    def link(self, old_size, new_size, *, old_layout=None, new_layout=None):
        require(uint(old_size) and uint(new_size) and old_size <= new_size <= self.tree.count,
                "prefix outside retained log")
        old_layout = self.layout if old_layout is None else old_layout
        new_layout = self.layout if new_layout is None else new_layout
        if old_size == new_size and old_layout == new_layout:
            return ()
        proof = []
        for start, stop in ((0, old_size), (old_size, new_size)):
            for width in aligned_widths(start, stop):
                proof.append(self.tree.layers[width.bit_length() - 1][start // width])
                start += width
        return tuple(proof)
