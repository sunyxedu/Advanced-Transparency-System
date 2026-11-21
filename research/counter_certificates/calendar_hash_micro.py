"""Bind all published roots and all changed slots of an irregular batch calendar."""

from dataclasses import dataclass
from struct import pack

import batch_hash_frontier as frontier
import hash_epoch_tables as tab
from packed_digit_runs import require
from vindex_history import uint


def order(keys, width):
    """Sort distinct nonnegative word-sized digits with at most q counters per pass."""
    if len(keys) < 2:
        return keys
    bits = len(keys).bit_length()-1
    radix = 1 << bits
    for shift in range(0, (width-1).bit_length(), bits):
        buckets = [[] for _ in range(radix)]
        for k in keys:
            buckets[(k >> shift) & (radix-1)].append(k)
        keys = [k for bucket in buckets for k in bucket]
    return keys


@dataclass(frozen=True)
class Column:
    first: int
    last: int
    before: bytes
    after: bytes
    count: int

    def wire(self):
        return pack('>QQI', self.first, self.last, self.count) + self.before + self.after


class Capture:
    def __init__(self, suite, level, cells, start=0):
        require(len(cells) == suite.radix and uint(start), 'bad initial page')
        self.suite, self.level, self.clock = suite, level, start
        self.cells = list(cells)
        self.tree = frontier.Tree([suite.label(level, d, v) for d, v in enumerate(cells)], suite.join)

    def publish(self, writes):
        s = self.suite
        require(writes and uint(self.clock+len(writes)), 'empty or overflowing local publication')
        final = {}
        for d, child in writes:
            require(uint(d) and d < s.radix, 'bad native digit')
            tab.valid_child(self.level, child)
            final[d] = child
        ds = order(list(final), s.radix)
        edits = [(d, self.cells[d], final[d]) for d in ds]
        tags = [(d, s.label(self.level, d, a), s.label(self.level, d, b)) for d, a, b in edits]
        before = self.tree.nodes[1]
        path = self.tree.stream(tags)
        first = self.clock
        self.clock += len(writes)
        for d in ds:
            self.cells[d] = final[d]
        return Column(first, self.clock, before, self.tree.nodes[1], len(ds)), edits, path


@dataclass
class Micro:
    domain: bytes
    columns: tuple
    roots: tab.Table
    changes: tab.Table
    groups: dict


def make(domain, radix, published):
    require(published, 'empty historical micro')
    columns = tuple(c for c, _, _ in published)
    roots = tab.Table(domain, b'R', [c.wire() for c in columns])
    slots = [[] for _ in range(radix)]
    for i, (c, edits, _) in enumerate(published):
        for j, (d, _, child) in enumerate(edits):
            slots[d].append((i, j, tab.edit(d, c.last, child)))
    locators = [[None] * c.count for c in columns]
    ordered = []
    for slot in slots:
        for i, j, change in slot:
            locators[i][j] = len(ordered)
            ordered.append(change)
    changes = tab.Table(domain, b'U', ordered)
    lookup = frontier.Tree(changes.tree[changes.width:], tab.pair)
    groups = {}
    for i, (c, edits, native) in enumerate(published):
        ix = locators[i]
        tags = [(j, lookup.nodes[lookup.width+j], lookup.nodes[lookup.width+j]) for j in ix]
        group = groups.setdefault(c.count.bit_length()-1, [])
        group.append((i, c, roots.path(i), edits, native, ix, lookup.stream(tags, read_only=True)))
    return Micro(domain, columns, roots, changes, groups)


def check_group(suite, level, domain, inputs, size_class, group):
    nr, roots, nu, changes = inputs
    tag = tab.h(b'MEtype01', domain, b'U')
    width = 1 << (nu-1).bit_length()
    seen = 0
    previous = -1
    require(group, 'empty historical batch class')
    for i, c, col_path, edits, native, indices, multi in group:
        require(uint(i) and previous < i < nr and 0 < c.count == len(edits) == len(indices)
                and c.count.bit_length()-1 == size_class and c.count <= suite.radix,
                'incorrect historical batch assignment')
        tab.verify_path(domain, b'R', nr, i, c.wire(), col_path, roots)
        actual, updates = [], []
        for (d, old, new), j in zip(edits, indices, strict=True):
            require(uint(j) and j < nu, 'change outside historical table')
            tab.valid_child(level, old)
            tab.valid_child(level, new)
            actual.append((d, suite.label(level, d, old), suite.label(level, d, new)))
            leaf = tab.h(b'MEleaf01', tag, tab.edit(d, c.last, new))
            updates.append((j, leaf, leaf))
        require(frontier.stream_check(suite.join, suite.radix, actual, native) == (c.before, c.after),
                'incorrect original published roots')
        old_read, new_read = frontier.stream_check(tab.pair, width, updates, multi)
        require(old_read == new_read and tab.h(b'MEroot01', tag, pack('>Q', nu), old_read) == changes,
                'unbound published slot changes')
        seen += c.count
        previous = i
    return len(group), seen


def verify(suite, level, micro):
    cols = micro.columns
    total = len(micro.changes.rows)
    require(cols and 0 < total <= 2*suite.radix and len(cols) <= total, 'historical micro exceeds window')
    before, clock = cols[0].before, cols[0].first
    for c in cols:
        require(before == c.before and clock == c.first and 0 < c.count <= c.last-c.first and uint(c.last),
                'nonconsecutive original publications')
        before, clock = c.after, c.last
    require(tab.Table(micro.domain, b'R', [c.wire() for c in cols]).root == micro.roots.root
            and tab.Table(micro.domain, b'U', micro.changes.rows).root == micro.changes.root,
            'different published tables')
    last = (-1, -1)
    for value in micro.changes.rows:
        d, version, _ = tab.parse_edit(value)
        require(last < (d, version), 'nonunique time-slot entry')
        last = (d, version)
    inputs = len(cols), micro.roots.root, total, micro.changes.root
    checked = changes = 0
    for size_class, group in micro.groups.items():
        n, q = check_group(suite, level, micro.domain, inputs, size_class, group)
        checked += n
        changes += q
    require(checked == len(cols) and changes == total, 'missing source batch or slot')
    return clock, before
