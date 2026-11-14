"""Complete raw correspondence with independent aligned source forests.

An interval has no old-prefix root/frontier witness. A complete prefix cover
must still authenticate its placement and all counters. These are full-witness
relations with research hash framing, not succinct proofs or RFC wire codecs.
"""

from dataclasses import dataclass

from .counted_history import branch_hash, build_tree, empty_root, leaf_hash, require
from .semantic_batches import projected
from .static_raw_catalog import DOMAIN, advice
from .streamed_openings import Cursor
from .streamed_routing import route


def valid_hash(value):
    return (type(value) is str and len(value) == 64
            and all(c in '0123456789abcdef' for c in value))


def segments(first, stop):
    require(type(first) is int and type(stop) is int and 0 <= first <= stop,
            'source interval bounds')
    out, position = [], first
    while position < stop:
        remaining = 1 << ((stop - position).bit_length() - 1)
        size = min(position & -position, remaining) if position else remaining
        out.append((position, size))
        position += size
    return tuple(out)


class ForestBuilder:
    def __init__(self, context, first, stop):
        self.context, self.position, self.stop = context, first, stop
        self.parts, self.part = segments(first, stop), 0
        self.stack, self.roots = [], []
        self.branches = self.peak_pending = 0

    def append(self, root):
        require(self.position < self.stop and valid_hash(root), 'source leaf digest')
        size = 1
        while self.stack and self.stack[-1][0] == size:
            _, left = self.stack.pop()
            size *= 2
            root = branch_hash(self.context, 'raw', size, left, root)
            self.branches += 1
        self.stack.append((size, root))
        self.peak_pending = max(self.peak_pending, len(self.stack))
        self.position += 1
        start, length = self.parts[self.part]
        if self.position == start + length:
            require(len(self.stack) == 1 and self.stack[0][0] == length, 'source piece shape')
            self.roots.append(self.stack.pop()[1])
            self.part += 1

    def finish(self):
        require(self.position == self.stop and self.part == len(self.parts)
                and not self.stack, 'incomplete source forest')
        return tuple(self.roots)


class PrefixBuilder:
    def __init__(self, context):
        self.context, self.count, self.stack, self.branches = context, 0, [], 0

    def append(self, first, stop, roots):
        parts = segments(first, stop)
        require(first == self.count and type(roots) is tuple and len(roots) == len(parts)
                and all(valid_hash(x) for x in roots), 'source cover adjacency/framing')
        for (start, size), root in zip(parts, roots):
            require(start == self.count, 'source piece placement')
            self.count += size
            while self.stack and self.stack[-1][0] == size:
                _, left = self.stack.pop()
                size *= 2
                root = branch_hash(self.context, 'raw', size, left, root)
                self.branches += 1
            require(not self.stack or self.stack[-1][0] > size, 'source peak order')
            self.stack.append((size, root))

    def root(self):
        if not self.stack:
            return empty_root(self.context, 'raw')
        size, root = self.stack[-1]
        for left_size, left in reversed(self.stack[:-1]):
            size += left_size
            root = branch_hash(self.context, 'raw', size, left, root)
        return root


@dataclass(frozen=True)
class RangeEnd:
    """A catalog query bound, NOT an authenticated prefix State."""
    context: str
    raw_count: int


@dataclass(frozen=True)
class Statement:
    context: str
    first: int
    stop: int
    raw_bytes: int
    count: int
    source_roots: tuple
    root: str

    def __post_init__(self):
        require(type(self.context) is str and type(self.first) is int and type(self.stop) is int
                and 0 <= self.first < self.stop, 'nonempty source interval')
        require(type(self.raw_bytes) is int and self.raw_bytes >= 0
                and type(self.count) is int and self.count >= 0, 'local source counters')
        require(type(self.source_roots) is tuple
                and len(self.source_roots) == len(segments(self.first, self.stop))
                and all(valid_hash(x) for x in self.source_roots) and valid_hash(self.root),
                'local source roots')

    @property
    def mass(self):
        return self.stop - self.first + self.raw_bytes + self.count

    @property
    def old(self):
        return RangeEnd(self.context, self.first)

    @property
    def new(self):
        return RangeEnd(self.context, self.stop)


@dataclass(frozen=True)
class Evidence:
    records: object
    controls: object


def source_projection(context, first, stop, records):
    forest, source = ForestBuilder(context, first, stop), Cursor(records)
    values, byte_count = [], 0
    for ordinal in range(first, stop):
        raw = source.take('missing interval raw record')
        require(type(raw) is bytes, 'interval raw record type')
        byte_count += len(raw)
        value = leaf_hash(context, 'raw', raw.hex())
        forest.append(value)
        for key in projected((raw,))[0]:
            if key >= 0:
                values.append((key, ordinal, value))
    source.finish('extra interval raw record')
    roots = forest.finish()
    return tuple(values), roots, dict(raw_bytes=byte_count, raw_records=stop - first,
                                      incidences=len(values), source_branches=forest.branches,
                                      source_roots=len(roots), source_peak_pending=forest.peak_pending)


def prepare(context, first, records):
    require(type(records) is tuple and len(records) > 0, 'nonempty raw tuple')
    stop = first + len(records)
    values, roots, work = source_projection(context, first, stop, iter(records))
    ordered = tuple(sorted(values, key=lambda row: row[:2]))
    tree = build_tree(context, DOMAIN, ordered)
    statement = Statement(context, first, stop, work['raw_bytes'], len(values), roots, tree.root)
    return statement, Evidence(records, tuple(advice(values))), ordered, tree


def verify(statement, evidence):
    require(type(statement) is Statement and type(evidence) is Evidence, 'local correspondence shape')
    values, roots, work = source_projection(statement.context, statement.first, statement.stop,
                                           evidence.records)
    require(roots == statement.source_roots and work['raw_bytes'] == statement.raw_bytes
            and len(values) == statement.count, 'local raw source/counter mismatch')
    size = 1 << (max(1, len(values)) - 1).bit_length()
    routed = route(list(values) + [None] * (size - len(values)), evidence.controls)
    ordered = routed[:len(values)]
    require(all(row is not None for row in ordered)
            and all(row is None for row in routed[len(values):]), 'local catalog padding')
    require(all(a[:2] < b[:2] for a, b in zip(ordered, ordered[1:])), 'local catalog sortedness')
    require(build_tree(statement.context, DOMAIN, ordered).root == statement.root,
            'local catalog correspondence')
    return tuple(ordered), work
