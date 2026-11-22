"""Authenticate composition of finite memory transformations on their actual page footprints."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from monotone_graph import Reader
from packed_digit_runs import require
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Desc:
    base: int
    height: int
    count: int
    before: bytes
    after: bytes

    def wire(self):
        changed = self.before != self.after
        return pack(">QBQB", self.base, self.height, self.count, changed) + self.before + (self.after if changed else b"")


@dataclass(frozen=True, slots=True, eq=False)
class MapNode:
    base: int
    height: int
    count: int
    value: bytes
    left: object = None
    right: object = None

    def header(self):
        return pack(">QBQ", self.base, self.height, self.count)


@dataclass(frozen=True, slots=True, eq=False)
class Node:
    entering: MapNode
    leaving: MapNode

    @property
    def summary(self):
        a = self.entering
        return Desc(a.base, a.height, a.count, a.value, self.leaving.value)

    def children(self):
        a, b = self.entering, self.leaving
        require(a.left is not None and b.left is not None, "missing materialized page subtrees")
        return Node(a.left, b.left), Node(a.right, b.right)


@dataclass(slots=True)
class Work:
    opens: int = 0
    joins: int = 0
    hashes: int = 0
    equal_scopes: int = 0
    disjoint_scopes: int = 0


class Builder:
    """Stream disjoint, address-ordered Patricia fragments, optionally retaining just the root."""

    def __init__(self, suite, *, retain, work):
        self.suite, self.retain, self.work = suite, retain, work
        self.nodes, self.operators = [], []
        self.previous = None

    def _reduce(self):
        self.operators.pop()
        right = self.nodes.pop()
        result = self.suite._join(self.nodes[-1], right, self.work)
        self.nodes[-1] = result if self.retain else self.suite._opaque(result.summary)

    def push(self, node):
        current = node.entering
        require(current.count > 0, "empty Patricia fragment")
        if self.previous is not None:
            require(self.previous.base + (1 << self.previous.height) <= current.base,
                    "overlapping or unordered stream fragments")
            height = (self.previous.base ^ current.base).bit_length()
            while self.operators and self.operators[-1] < height:
                self._reduce()
            self.operators.append(height)
        self.nodes.append(node if self.retain else self.suite._opaque(node.summary))
        self.previous = current if self.retain else self.nodes[-1].entering

    def finish(self):
        while self.operators:
            self._reduce()
        return self.nodes[0] if self.nodes else self.suite.empty


class Suite:
    def __init__(self, scope, bits=22):
        require(digest(scope) and type(bits) is int and 1 <= bits <= 63, "invalid scoped page universe")
        self.scope, self.bits = scope, bits
        self.domain = sha256(b"SCpage01" + scope + bytes([bits])).digest()
        empty = MapNode(0, 0, 0, sha256(b"SCempty1" + self.domain).digest())
        self.empty = Node(empty, empty)

    @staticmethod
    def describe(node):
        return node.summary

    def validate(self, d):
        require(type(d) is Desc and uint(d.base) and uint(d.count) and type(d.height) is int
                and 0 <= d.height <= self.bits and d.base < 1 << self.bits
                and d.base % (1 << d.height) == 0 and digest(d.before) and digest(d.after),
                "invalid scoped subtree header")
        if d.count == 0:
            require(d == self.empty.summary, "noncanonical empty scope")
        elif d.height:
            require(2 <= d.count <= 1 << d.height, "invalid compressed branch count")
        else:
            require(d.count == 1, "invalid scoped page leaf")

    def _read(self, reader):
        base, height, count = reader.number(8), reader.number(1), reader.number(8)
        changed = reader.number(1)
        require(changed <= 1, "invalid page change flag")
        before = reader.take(32)
        after = reader.take(32) if changed else before
        require(not changed or before != after, "explicit unchanged digest")
        d = Desc(base, height, count, before, after)
        self.validate(d)
        return d

    def from_wire(self, packet):
        reader = Reader(packet)
        d = self._read(reader)
        reader.done()
        return d

    def seal(self, d):
        self.validate(d)
        return sha256(b"SCstate1" + self.domain + d.wire()).digest()

    @staticmethod
    def _opaque(d):
        before = MapNode(d.base, d.height, d.count, d.before)
        after = before if d.before == d.after else MapNode(d.base, d.height, d.count, d.after)
        return Node(before, after)

    def _join(self, left, right, work):
        l, r = left.entering, right.entering
        height = (l.base ^ r.base).bit_length()
        require(l.count and r.count and l.base < r.base and max(l.height, r.height) < height,
                "overlapping or reversed Patricia children")
        base = (l.base >> height) << height
        count = l.count + r.count
        prefix = b"SCfork01" + self.domain + l.header() + r.header()

        def branch(first, second):
            value = sha256(prefix + first.value + second.value).digest()
            work.hashes += 1
            return MapNode(base, height, count, value, first, second)

        entering = branch(l, r)
        leaving = entering
        if l.value != left.leaving.value or r.value != right.leaving.value:
            leaving = branch(left.leaving, right.leaving)
        work.joins += 1
        return Node(entering, leaving)

    def build(self, pages, *, work=None):
        """Build both canonical Patricia trees in linear work once page indices are sorted."""
        work = Work() if work is None else work
        builder = Builder(self, retain=True, work=work)
        for index, before, after in pages:
            require(uint(index) and index < 1 << self.bits and digest(before) and digest(after),
                    "invalid page index or digest")
            builder.push(self._opaque(Desc(index, 0, 1, before, after)))
        return builder.finish()

    def _merge(self, left, right, split, work):
        a, b = left.entering, right.entering
        if not a.count:
            return right
        if not b.count:
            return left
        if a.base + (1 << a.height) <= b.base:
            work.disjoint_scopes += 1
            return self._join(left, right, work)
        if b.base + (1 << b.height) <= a.base:
            work.disjoint_scopes += 1
            return self._join(right, left, work)
        if a.height == b.height:
            if a.count == b.count and left.leaving.value == b.value:
                work.equal_scopes += 1
                # Old input and new output remain two independent persistent trees.
                return Node(a, right.leaving)
            require(a.height > 0, "consecutive memory segments disagree on a page")
            al, ar = split(left)
            bl, br = split(right)
            return self._join(self._merge(al, bl, split, work), self._merge(ar, br, split, work), work)
        if a.height > b.height:
            al, ar = split(left)
            if b.base < a.base + (1 << (a.height - 1)):
                al = self._merge(al, right, split, work)
            else:
                ar = self._merge(ar, right, split, work)
            return self._join(al, ar, work)
        bl, br = split(right)
        if a.base < b.base + (1 << (b.height - 1)):
            bl = self._merge(left, bl, split, work)
        else:
            br = self._merge(left, br, split, work)
        return self._join(bl, br, work)

    def stitch(self, left, right, *, work=None):
        work = Work() if work is None else work
        packet = bytearray(b"SCjoin01")

        def split(node):
            children = node.children()
            for child in children:
                packet.extend(child.summary.wire())
            work.opens += 1
            return children

        merged = self._merge(left, right, split, work)
        return merged, bytes(packet)

    def verify(self, left, right, packet, *, work=None):
        self.validate(left)
        self.validate(right)
        work = Work() if work is None else work
        reader = Reader(packet)
        require(reader.take(8) == b"SCjoin01" and len(packet) <=
                8 + 164 * (max(0, left.count - 1) + max(0, right.count - 1)), "invalid scoped join length")

        def split(node):
            a, b = self._opaque(self._read(reader)), self._opaque(self._read(reader))
            require(self._join(a, b, work).summary == node.summary, "different scoped child commitment")
            work.opens += 1
            return a, b

        result = self._merge(self._opaque(left), self._opaque(right), split, work)
        reader.done()
        return result.summary

    def entries(self, node):
        """Enumerate the joint interface for attachment to the original absolute VM roots."""
        pages = []

        def walk(pair):
            a = pair.entering
            if a.count == 1:
                pages.append((a.base, a.value, pair.leaving.value))
            elif a.count:
                left, right = pair.children()
                walk(left)
                walk(right)

        walk(node)
        return pages
