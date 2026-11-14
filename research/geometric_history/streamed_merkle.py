"""Streaming, position-bound Merkle roots and selected paths for diagnostics.

This framed format is not CT or Fractal's wire format. The observer retains
hash frontiers and requested paths, never the full leaf or internal-node tape.
"""

from dataclasses import dataclass
from hashlib import sha256

from .counted_history import require


def prefix(context, size, width):
    require(type(context) is bytes and len(context) < 1 << 32, 'Merkle context')
    require(type(size) is int and 0 < size < 1 << 64 and size & (size - 1) == 0,
            'Merkle size')
    require(type(width) is int and 0 < width < 1 << 32, 'Merkle width')
    return (b'fri-stream-merkle-v1' + len(context).to_bytes(4, 'big') + context
            + size.to_bytes(8, 'big') + width.to_bytes(4, 'big'))


def leaf_hash(tag, width, index, value):
    require(type(value) is int and 0 <= value < 1 << (8 * width), 'Merkle value')
    return sha256(tag + b'L' + index.to_bytes(8, 'big') + value.to_bytes(width, 'big')).digest()


def branch_hash(tag, height, start, left, right):
    return sha256(tag + b'N' + height.to_bytes(8, 'big') + start.to_bytes(8, 'big')
                  + left + right).digest()


@dataclass(frozen=True)
class Opening:
    index: int
    value: int
    siblings: tuple


@dataclass(frozen=True)
class Node:
    start: int
    height: int
    root: bytes
    low: int
    high: int


class MerkleStream:
    def __init__(self, context, size, width, targets=()):
        self.tag, self.size, self.width = prefix(context, size, width), size, width
        require(type(targets) is tuple
                and all(type(i) is int and 0 <= i < size for i in targets)
                and all(a < b for a, b in zip(targets, targets[1:])), 'Merkle targets')
        self.targets, self.paths, self.values = targets, {i: [] for i in targets}, {}
        self.stack, self.count, self.cursor = [], 0, 0
        self.closed, self.result = False, None
        self.stats = dict(leaf_hashes=0, branch_hashes=0, path_digests=0, peak_frontier=0)

    def push(self, value):
        require(not self.closed and self.count < self.size, 'Merkle input length')
        digest = leaf_hash(self.tag, self.width, self.count, value)
        low = self.cursor
        if self.cursor < len(self.targets) and self.targets[self.cursor] == self.count:
            self.values[self.count] = value
            self.cursor += 1
        node = Node(self.count, 0, digest, low, self.cursor)
        self.count += 1
        self.stats['leaf_hashes'] += 1
        while self.stack and self.stack[-1].height == node.height:
            left = self.stack.pop()
            require(left.start + (1 << left.height) == node.start
                    and left.high == node.low, 'Merkle frontier')
            for j in range(left.low, left.high):
                self.paths[self.targets[j]].append(node.root)
            for j in range(node.low, node.high):
                self.paths[self.targets[j]].append(left.root)
            self.stats['path_digests'] += node.high - left.low
            root = branch_hash(self.tag, node.height + 1, left.start, left.root, node.root)
            self.stats['branch_hashes'] += 1
            node = Node(left.start, node.height + 1, root, left.low, node.high)
        self.stack.append(node)
        self.stats['peak_frontier'] = max(self.stats['peak_frontier'], len(self.stack))

    def finish(self):
        require(not self.closed and self.count == self.size and len(self.stack) == 1
                and self.cursor == len(self.targets), 'Merkle stream incomplete')
        self.closed = True
        self.result = (self.stack[0].root,
                       tuple(Opening(i, self.values[i], tuple(self.paths[i])) for i in self.targets))
        return self.result

    def tap(self, source):
        """Pass each value through immediately; finish only after exact EOF."""
        stream, missing = iter(source), object()
        for _ in range(self.size):
            value = next(stream, missing)
            require(value is not missing, 'short Merkle source')
            self.push(value)
            yield value
        require(next(stream, missing) is missing, 'long Merkle source')
        self.finish()


def scan(context, size, width, source, targets=()):
    observer = MerkleStream(context, size, width, targets)
    for _ in observer.tap(source):
        pass
    return observer.result, observer.stats


def verify_opening(context, size, width, root, opening):
    tag = prefix(context, size, width)
    require(type(root) is bytes and len(root) == 32 and type(opening) is Opening,
            'Merkle opening frame')
    i, value, siblings = opening.index, opening.value, opening.siblings
    require(type(i) is int and 0 <= i < size and type(siblings) is tuple
            and len(siblings) == size.bit_length() - 1
            and all(type(x) is bytes and len(x) == 32 for x in siblings), 'Merkle path frame')
    out = leaf_hash(tag, width, i, value)
    for level, sibling in enumerate(siblings):
        left, right = (sibling, out) if i >> level & 1 else (out, sibling)
        start = (i >> (level + 1)) << (level + 1)
        out = branch_hash(tag, level + 1, start, left, right)
    require(out == root, 'Merkle opening root')
    return value
