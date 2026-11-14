"""Full raw-block correspondence and complete sorted-catalog query relations.

No mutable index or intermediate update witness is an input. This is a full
witness verifier, not a succinct argument or a compiled general raw parser.
"""

from bisect import bisect_left
from dataclasses import dataclass

from .batch_openings import Atom, Opaque
from .counted_history import branch_hash, build_tree, digest, empty_root, leaf_hash, require, split
from .semantic_batches import projected
from .streamed_openings import AppendFrontier, Cursor
from .streamed_routing import configure, route


DOMAIN = 'static-raw-catalog-v1'


@dataclass(frozen=True)
class State:
    context: str
    raw_count: int
    raw_root: str
    raw_bytes: int
    incidences: int

    def __post_init__(self):
        require(type(self.context) is str and type(self.raw_root) is str
                and len(self.raw_root) == 64, 'source state framing')
        require(all(type(x) is int and x >= 0 for x in
                    (self.raw_count, self.raw_bytes, self.incidences)), 'source counters')

    @property
    def mass(self):
        return 1 + self.raw_count + self.raw_bytes + self.incidences

    def pin(self):
        return digest(self.context, DOMAIN + '/state', self.raw_count, self.raw_root,
                      self.raw_bytes, self.incidences)


def genesis(context):
    return State(context, 0, empty_root(context, 'raw'), 0, 0)


def check_step(old, new):
    require(type(old) is State and type(new) is State and old.context == new.context,
            'source endpoint/context')
    require(old.raw_count <= new.raw_count and old.raw_bytes <= new.raw_bytes
            and old.incidences <= new.incidences, 'source monotonicity')
    if old.raw_count == new.raw_count:
        require(old == new, 'changed empty source')


@dataclass(frozen=True)
class Statement:
    old: State
    new: State
    root: str

    @property
    def count(self):
        return self.new.incidences - self.old.incidences


@dataclass(frozen=True)
class Evidence:
    records: object
    frontier: tuple
    controls: object


def entries(context, first, records):
    out = []
    for ordinal, raw in enumerate(records, first):
        value = leaf_hash(context, 'raw', raw.hex())
        for key in projected((raw,))[0]:
            if key >= 0:
                out.append((key, ordinal, value))
    return tuple(out)


def advice(values):
    size = 1 << (max(1, len(values)) - 1).bit_length()
    keys = [(0, row[0], row[1]) for row in values] + [(1, 0, 0)] * (size - len(values))
    permutation = [0] * size
    for destination, source in enumerate(sorted(range(size), key=keys.__getitem__)):
        permutation[source] = destination
    return configure(permutation)


def verify(statement, evidence):
    require(type(statement) is Statement and type(evidence) is Evidence, 'correspondence shape')
    old, new = statement.old, statement.new
    check_step(old, new)
    source = Cursor(evidence.records)
    if old == new:
        require(evidence.frontier == () and statement.root == empty_root(old.context, DOMAIN),
                'identity catalog')
        source.finish('identity raw data')
        Cursor(evidence.controls).finish('identity controls')
        return (), dict(raw_bytes=0, raw_records=0, incidences=0)
    raw_tree = AppendFrontier(old.context, 'raw', old.raw_count, old.raw_root, evidence.frontier)
    values, raw_bytes = [], 0
    for ordinal in range(old.raw_count, new.raw_count):
        raw = source.take('missing raw record')
        require(type(raw) is bytes, 'raw record type')
        raw_bytes += len(raw)
        raw_tree.append(raw.hex())
        values.extend(entries(old.context, ordinal, (raw,)))
    source.finish('extra raw record')
    count, root, _ = raw_tree.finish()
    require(new == State(old.context, count, root, old.raw_bytes + raw_bytes,
                         old.incidences + len(values)), 'raw source/counter mismatch')
    size = 1 << (max(1, len(values)) - 1).bit_length()
    routed = route(values + [None] * (size - len(values)), evidence.controls)
    actual = routed[:len(values)]
    require(all(row is not None for row in actual) and
            all(row is None for row in routed[len(values):]), 'active catalog framing')
    require(all(a[:2] < b[:2] for a, b in zip(actual, actual[1:])), 'catalog not strictly sorted')
    require(build_tree(old.context, DOMAIN, actual).root == statement.root, 'catalog correspondence')
    return actual, dict(raw_bytes=raw_bytes, raw_records=count - old.raw_count, incidences=len(actual))


def open_span(tree, lo, hi):
    require(0 <= lo <= hi <= tree.count, 'catalog span')
    out = []

    def walk(part, start):
        if start >= hi or start + part.count <= lo:
            out.append(Opaque(part.root))
        elif part.count == 1:
            out.append(Atom(part.value))
        else:
            walk(part.left, start)
            walk(part.right, start + part.left.count)

    if lo < hi:
        walk(tree, 0)
    return tuple(out)


def read_span(statement, lo, hi, proof):
    require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= statement.count,
            'catalog proof span')
    source, out = Cursor(proof), []

    def walk(size, start):
        if start >= hi or start + size <= lo:
            item = source.take('missing catalog sibling')
            require(type(item) is Opaque and type(item.root) is str and len(item.root) == 64,
                    'catalog sibling framing')
            return item.root
        if size == 1:
            item = source.take('missing catalog leaf')
            require(type(item) is Atom and type(item.value) is tuple and len(item.value) == 3,
                    'catalog leaf framing')
            key, raw, value = item.value
            require(type(key) is int and key >= 0 and type(raw) is int
                    and statement.old.raw_count <= raw < statement.new.raw_count
                    and type(value) is str and len(value) == 64, 'catalog tuple')
            out.append(item.value)
            return leaf_hash(statement.old.context, DOMAIN, item.value)
        at = split(size)
        return branch_hash(statement.old.context, DOMAIN, size,
                           walk(at, start), walk(size - at, start + at))

    if lo < hi:
        require(walk(statement.count, 0) == statement.root, 'catalog span root')
    else:
        require(statement.count == 0 and statement.root == empty_root(statement.old.context, DOMAIN),
                'missing nonempty catalog opening')
    source.finish('extra catalog proof')
    return tuple(out)


@dataclass(frozen=True)
class Window:
    low: int
    high: int
    proof: tuple
    payloads: tuple


def make_window(tree, values, key, start, stop, raw, latest=False):
    high = bisect_left(values, (key, stop), key=lambda row: row[:2])
    low = max(0, high - 1) if latest else bisect_left(values, (key, start), key=lambda row: row[:2])
    first = low if latest else max(0, low - 1)
    last = min(len(values), high + 1)
    selected = [row for row in values[low:high] if row[0] == key and start <= row[1] < stop]
    return Window(low, high, open_span(tree, first, last),
                  tuple(bytes.fromhex(raw.values[row[1]]) for row in selected))


def verify_window(statement, key, start, stop, packet, latest=False):
    require(type(key) is int and key >= 0 and type(start) is int and type(stop) is int
            and 0 <= start <= stop and type(latest) is bool, 'window query scope')
    require(type(packet) is Window and type(packet.low) is int and type(packet.high) is int
            and 0 <= packet.low <= packet.high <= statement.count
            and type(packet.payloads) is tuple, 'window framing')
    low, high = packet.low, packet.high
    if latest:
        require(low == max(0, high - 1), 'latest predecessor rank')
    first = low if latest else max(0, low - 1)
    last = min(statement.count, high + 1)
    opened = read_span(statement, first, last, packet.proof)
    by_rank = dict(zip(range(first, last), opened))
    if high < statement.count:
        require(by_rank[high][:2] >= (key, stop), 'upper successor')
    if latest:
        selected = () if not high else (by_rank[high - 1],)
        require(not selected or selected[0][:2] < (key, stop), 'latest predecessor')
        selected = tuple(row for row in selected if row[0] == key and start <= row[1] < stop)
    else:
        if low:
            require(by_rank[low - 1][:2] < (key, start), 'lower predecessor')
        selected = tuple(by_rank[i] for i in range(low, high))
        require(all(row[0] == key and start <= row[1] < stop for row in selected), 'range entries')
    require(len(selected) == len(packet.payloads), 'window output count')
    answer = []
    for row, payload in zip(selected, packet.payloads):
        require(type(payload) is bytes and leaf_hash(statement.old.context, 'raw', payload.hex()) == row[2],
                'output raw binding')
        answer.append((row[1], payload))
    return tuple(answer)
