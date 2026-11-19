"""Preserve ordered original occurrences when equal keys coalesce at multiple routing levels."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from packed_digit_runs import require
from vindex_history import digest


@dataclass(frozen=True, slots=True)
class Ref:
    first: int
    last: int
    count: int
    root: bytes

    def encode(self):
        require(all(type(i) is int for i in (self.first, self.last, self.count))
                and 0 <= self.first <= self.last < 1 << 64 and 1 <= self.count <= self.last-self.first+1
                and self.count < 1 << 64 and (self.count == 1) == (self.first == self.last)
                and digest(self.root), "bad history descriptor")
        return pack(">QQQ", self.first, self.last, self.count)+self.root


def atom(position, value):
    require(type(position) is int and 0 <= position < 1 << 64 and digest(value), "bad original leaf")
    return Ref(position, position, 1, sha256(b"NPATOM01"+pack(">Q", position)+value).digest())


def join(left, right):
    payload = left.encode()+right.encode()
    require(left.last < right.first, "overlapping original histories")
    return Ref(left.first, right.last, left.count+right.count, sha256(b"NPJOIN01"+payload).digest())


@dataclass(frozen=True, slots=True)
class Node:
    ref: Ref
    value: bytes | None = None
    children: tuple | None = None

    @classmethod
    def single(cls, position, value):
        return cls(atom(position, value), value)

    @classmethod
    def branch(cls, left, right):
        return cls(join(left.ref, right.ref), children=(left, right))


def fold(peaks, combine):
    root = None
    for left in reversed(peaks):
        root = left if root is None else combine(left, root)
    return root


def carry(count, peaks, child, combine):
    while count & 1:
        child = combine(peaks.pop(), child)
        count >>= 1
    peaks.append(child)


def append_ref(inputs, old, peaks, child):
    require(type(inputs) is int and inputs >= 0 and type(peaks) is tuple and
            len(peaks) == inputs.bit_count() and fold(peaks, join) == old, "unbound local posting frontier")
    child.encode()
    new = list(peaks)
    carry(inputs, new, child, join)
    return fold(new, join)


class Group:
    def __init__(self):
        self.inputs = 0
        self.peaks = []

    def append(self, child):
        old = tuple(v.ref for v in self.peaks)
        carry(self.inputs, self.peaks, child, Node.branch)
        self.inputs += 1
        return old

    def root(self):
        return fold(self.peaks, Node.branch)


def selected(roots, low, high, latest):
    require(type(low) is int and type(high) is int and 0 <= low <= high <= 1 << 64 and
            type(latest) is bool, "bad historical window")
    for ref in roots:
        require(type(ref) is Ref, "bad history reference")
        ref.encode()
    require(all(x.last < y.first for x, y in zip(roots, roots[1:])), "unordered per-level histories")
    hits = [i for i, ref in enumerate(roots) if low < high and low <= ref.last and ref.first < high]
    return hits[-1:] if latest else hits


def prove(roots, low, high, latest):
    stack = [roots[i] for i in reversed(selected([v.ref for v in roots], low, high, latest))]
    tape = []
    while stack:
        node = stack.pop()
        if node.ref.last < low or high <= node.ref.first:
            continue
        if node.ref.count == 1:
            tape.append(node.value)
        else:
            left, right = node.children
            tape.append((left.ref, right.ref))
            if latest:
                stack.append(right if right.ref.first < high else left)
            else:
                stack.extend((right, left))
    return tuple(tape)


def read(roots, low, high, latest, proof):
    require(type(roots) is tuple and type(proof) is tuple, "bad nested history proof")
    stack = [roots[i] for i in reversed(selected(roots, low, high, latest))]
    items, output = iter(proof), []
    while stack:
        ref = stack.pop()
        if ref.last < low or high <= ref.first:
            continue
        item = next(items, None)
        if ref.count == 1:
            require(atom(ref.first, item) == ref, "unbound original history leaf")
            output.append((ref.first, item))
        else:
            require(type(item) is tuple and len(item) == 2 and all(type(r) is Ref for r in item)
                    and join(*item) == ref, "unbound nested history fork")
            left, right = item
            if latest:
                stack.append(right if right.first < high else left)
            else:
                stack.extend((right, left))
    extra = object()
    require(next(items, extra) is extra, "unused nested history evidence")
    return tuple(output)
