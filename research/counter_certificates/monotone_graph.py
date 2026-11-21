"""Authenticate sparse changes and their positive dependencies against a single binary hash root."""

from hashlib import sha256
from struct import pack

from batch_hash_frontier import order
from packed_digit_runs import require
from vindex_history import digest


class Reader:
    def __init__(self, data):
        require(type(data) is bytes, 'expected graph packet bytes')
        self.data, self.at = data, 0

    def take(self, n):
        require(0 <= n <= len(self.data)-self.at, 'truncated graph packet')
        start = self.at
        self.at += n
        return self.data[start:self.at]

    def number(self, width):
        return int.from_bytes(self.take(width), 'big')

    def value(self):
        value = self.take(self.number(4))
        return value or None

    def done(self):
        require(self.at == len(self.data), 'trailing graph data')


def field(value):
    require(value is None or type(value) is bytes and 0 < len(value) < 1 << 32, 'invalid graph cell')
    return pack('>I', len(value) if value is not None else 0) + (value or b'')


class Layout:
    def __init__(self, scope, height):
        require(digest(scope) and type(height) is int and 1 <= height <= 62, 'invalid graph namespace')
        self.scope, self.height, self.width = scope, height, 1 << height
        self.empty = [sha256(b'MG-empty1'+scope).digest()]
        for _ in range(height):
            self.empty.append(self.join(self.empty[-1], self.empty[-1]))

    @staticmethod
    def join(left, right):
        return sha256(b'MG-join1'+left+right).digest()

    def leaf(self, value):
        return self.empty[0] if value is None else sha256(b'MG-leaf1'+self.scope+value).digest()

    def address(self, index):
        require(type(index) is int and 0 <= index < self.width, 'address outside graph')


def walk_frontier(layout, addresses, visit_leaf, visit_missing, visit_branch):
    pos = 0

    def visit(node, lo, height):
        nonlocal pos
        if pos == len(addresses) or addresses[pos] >= lo + (1 << height):
            return visit_missing(node, height)
        if height == 0:
            require(addresses[pos] == lo, 'incorrect graph frontier ordering')
            pos += 1
            return visit_leaf(node, lo)
        mid = lo + (1 << (height-1))
        left = visit(2*node, lo, height-1)
        right = visit(2*node+1, mid, height-1)
        return visit_branch(node, left, right)

    return visit(1, 0, layout.height)


def _frontier(layout, addresses, visit_leaf, visit_missing, modified=None):
    def remember(node, old, new):
        if modified is not None and old != new:
            modified.append((node, new))
        return old, new

    def branch(node, left, right):
        a, b = left
        c, d = right
        old = layout.join(a, c)
        return remember(node, old, old if a == b and c == d else layout.join(b, d))

    return walk_frontier(layout, addresses, lambda n,i:remember(n, *visit_leaf(i)), visit_missing, branch)


def _evidence(layout, nodes, old, new, modified=None):
    """Unchanged frontier subtrees can be fetched from either endpoint."""
    addresses = order(list(new), layout.width)
    parts = [b'MGpatch1', pack('>I', len(addresses))]
    for i in addresses:
        layout.address(i)
        changed = old[i] != new[i]
        parts.extend((pack('>QB', i, int(changed)), field(old[i])))
        if changed:
            parts.append(field(new[i]))
    opaque = bytearray()
    visited = 0

    def missing(node, height):
        nonlocal visited
        value = nodes.get(node, layout.empty[height])
        if value != layout.empty[height]:
            opaque.extend(pack('>I', visited) + value)
        visited += 1
        return value, value

    def hashes(i):
        first = layout.leaf(old[i])
        return first, first if old[i] == new[i] else layout.leaf(new[i])

    roots = _frontier(layout, addresses, hashes, missing, modified)
    parts.extend((pack('>I', len(opaque)//36), opaque))
    return *roots, b''.join(parts)


def fields(layout, packet):
    r = Reader(packet)
    require(r.take(8) == b'MGpatch1', 'incorrect graph packet type')
    n = r.number(4)
    require(n <= layout.width and 13*n <= len(packet)-r.at, 'invalid graph disclosure count')
    old, new, changes = {}, {}, set()
    last = -1
    for _ in range(n):
        i, flag = r.number(8), r.number(1)
        require(last < i < layout.width and flag <= 1, 'duplicate or invalid graph cell')
        before = r.value()
        after = r.value() if flag else before
        require(not flag or before != after, 'redundant graph write')
        old[i], new[i], last = before, after, i
        if flag:
            changes.add(i)
    n = r.number(4)
    require(36*n == len(packet)-r.at, 'incorrect opaque graph frontier length')
    opaque, previous = {}, -1
    for _ in range(n):
        i = r.number(4)
        require(i > previous, 'unordered opaque graph frontier')
        opaque[i], previous = r.take(32), i
    r.done()
    return old, new, changes, opaque


def decode(layout, packet):
    old, new, changes, opaque = fields(layout, packet)
    count = 0

    def missing(_, height):
        nonlocal count
        v = opaque.get(count)
        count += 1
        require(v is None or v != layout.empty[height], 'explicit default graph sibling')
        root = layout.empty[height] if v is None else v
        return root, root

    roots = _frontier(layout, list(new), lambda i: (layout.leaf(old[i]), layout.leaf(new[i])), missing)
    require(not opaque or next(reversed(opaque)) < count, 'unused opaque graph sibling')
    return *roots, old, new, changes


def _required(rules, changes, new):
    wanted = set(changes)
    for i in changes:
        wanted.update(rules.deps(i, new[i]))
    return wanted


def check_changes(rules, old, new, changes):
    require(_required(rules, changes, new) == new.keys(), 'missing or extra graph dependency')
    for i in changes:
        rules.extension(i, old[i], new[i])
        rules.check(i, new[i], new)


def verify(rules, old_root, new_root, packet):
    before, after, old, new, changes = decode(rules.layout, packet)
    require(before == old_root and after == new_root, 'graph patch differs from its pinned endpoints')
    check_changes(rules, old, new, changes)
    return len(changes)


def read(layout, root, indices, packet):
    before, after, _, new, changes = decode(layout, packet)
    require(not changes and before == root == after and set(indices) == new.keys(), 'incorrect graph read opening')
    return new


class Archive:
    def __init__(self, rules):
        self.rules, self.layout = rules, rules.layout
        self.cells, self.nodes = {}, {}

    @property
    def root(self):
        return self.nodes.get(1, self.layout.empty[-1])

    def update(self, writes):
        """Validate the entire patch before publishing; return previous values for flat interval merges."""
        changed = {i: body for i, body in writes.items() if body != self.cells.get(i)}
        for i, body in changed.items():
            self.layout.address(i)
            self.rules.extension(i, self.cells.get(i), body)
        needed = _required(self.rules, changed, changed)
        old = {i: self.cells.get(i) for i in needed}
        new = old | changed
        modified = []
        before, after, packet = _evidence(self.layout, self.nodes, old, new, modified)
        require(before == self.root, 'wrong original graph root')
        verify(self.rules, before, after, packet)
        self.nodes.update(modified)
        self.cells.update(changed)
        return {i: old[i] for i in changed}, packet

    def certify_since(self, original, previous):
        """One proof at the present endpoint, independently of earlier patch packets."""
        now = {i: self.cells.get(i) for i in previous if previous[i] != self.cells.get(i)}
        needed = _required(self.rules, now, now)
        new = {i: self.cells.get(i) for i in needed}
        old = {i: previous[i] if i in now else new[i] for i in needed}
        a, b, packet = _evidence(self.layout, self.nodes, old, new)
        require(a == original and b == self.root, 'edits do not span the stated graph interval')
        verify(self.rules, a, b, packet)
        return packet

    def opening(self, indices):
        current = {i: self.cells.get(i) for i in indices}
        return _evidence(self.layout, self.nodes, current, current)[2]
