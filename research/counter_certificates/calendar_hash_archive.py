"""Archive exactly the issued native page clocks, including nonuniform batches and repeated writes."""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from struct import pack

import calendar_hash_micro as micro
import hash_epoch_tables as tab
from hash_window_archive import Node, build, materialize, native
from historical_point_vector import Pin
from packed_digit_runs import require


def batch_tree(suite, level, root, edits):
    i = 0

    def walk(node, lo, hi):
        nonlocal i
        if i == len(edits) or edits[i][0] >= hi:
            return node
        if lo+1 == hi:
            d, old, new = edits[i]
            require(d == lo and node.value == old, 'wrong original hot slot')
            i += 1
            return Node(suite.label(level, d, new), value=new)
        mid = (lo+hi)//2
        left = walk(node.left, lo, mid)
        right = walk(node.right, mid, hi)
        return Node(suite.join(left.root, right.root), left, right)

    result = walk(root, 0, suite.radix)
    require(i == len(edits), 'incomplete published batch')
    return result


@dataclass(frozen=True)
class Head:
    first: int
    last: int
    before: bytes
    after: bytes
    count: int
    edits: int
    roots: bytes
    lives: bytes


class Tables:
    def __init__(self, domain, first, last, before, after, columns, lives, radix):
        self.domain = domain
        self.columns = tuple(columns)
        self.clocks = [c.last for c in columns]
        self.roots = tab.Table(domain, b'R', [c.wire() for c in columns])
        self.lives = tab.Table(domain, b'D', lives)
        self.head = Head(first, last, before, after, len(columns), len(lives)-radix, self.roots.root, self.lives.root)
        self.born = {}
        for i, row in enumerate(lives):
            digit, birth, _, _ = tab.parse_life(row)
            self.born.setdefault(digit, []).append((birth, i))

    def opening(self, pin, d):
        i = bisect_left(self.clocks, pin.version)
        require(i < len(self.clocks) and self.clocks[i] == pin.version and self.columns[i].after == pin.root,
                'unpublished native clock or root')
        entries = self.born[d]
        rank = bisect_right(entries, (pin.version, len(self.lives.rows)))-1
        index = entries[rank][1]
        row = self.lives.rows[index]
        _, _, _, child = tab.parse_life(row)
        return child, (i, self.columns[i], self.roots.path(i), index, row, self.lives.path(index))


def check_point(domain, radix, level, head, pin, digit, proof):
    i, column, column_path, ix, row, life_path = proof
    require(head.first < pin.version <= head.last and column.last == pin.version and column.after == pin.root,
            'different issued original page')
    tab.verify_path(domain, b'R', head.count, i, column.wire(), column_path, head.roots)
    tab.verify_path(domain, b'D', radix+head.edits, ix, row, life_path, head.lives)
    d, start, end, child = tab.parse_life(row)
    require(d == digit and 0 <= d < radix and start <= pin.version and (not end or pin.version < end),
            'slot not live at requested native root')
    tab.valid_child(level, child)
    return child


def extend(suite, level, prior, segment):
    last, root = micro.verify(suite, level, segment)
    old = prior.head
    c = segment.columns[0]
    require(prior.domain == segment.domain and c.first == old.last and c.before == old.after
            and old.edits + len(segment.changes.rows) <= 2*suite.radix, 'wrong historical merge')
    lives = tab.merge_lifetimes(suite.radix, old.first, c.first, last, prior.lives.rows, segment.changes.rows)
    return Tables(prior.domain, old.first, last, old.before, root, prior.columns+segment.columns, lives, suite.radix)


class Page:
    """Full-disclosure reference compiler. Verified table heads stand in for a succinct static backend."""
    def __init__(self, suite, level, address, cells, start=0):
        self.s, self.level, self.address = suite, level, address
        self.current = micro.Capture(suite, level, cells, start)
        self.tree = build(suite, level, cells)
        self.first = self.base = self.tree
        self.initial = self.begin = start
        self.hot = {start: self.tree}
        self.pending, self.mass, self.work = [], 0, 0
        self.tables, self.stops = [], []
        self.closures = 0

    def publish(self, writes):
        self.seal()
        c, edits, proof = self.current.publish(writes)
        self.tree = batch_tree(self.s, self.level, self.tree, edits)
        require(c.after == self.tree.root, 'hot and archived native hash roots differ')
        self.hot[c.last] = self.tree
        self.pending.append((c, edits, proof))
        self.mass += c.count
        top, depth = micro.frontier.shape(self.s.radix, c.count)
        self.work += top+c.count*(1+depth)
        self.seal()
        return Pin(c.last, c.after)

    def seal(self):
        if max(self.work, self.mass) < self.s.radix:
            return
        s, level = self.s, self.level
        domain = tab.h(b'HCpage01', s.context, pack('>BQQ', level, self.address, self.begin))
        if self.tables and self.tables[-1].head.first == self.begin:
            prior = self.tables[-1]
        else:
            lives = [tab.life(i, self.begin, 0, v) for i, v in enumerate(materialize(self.base))]
            prior = Tables(domain, self.begin, self.begin, self.base.root, self.base.root, [], lives, s.radix)
        seg = micro.make(domain, s.radix, self.pending)
        result = extend(s, level, prior, seg)
        if self.tables and self.tables[-1].head.first == self.begin:
            self.tables[-1], self.stops[-1] = result, result.head.last
        else:
            self.tables.append(result)
            self.stops.append(result.head.last)
        self.closures += 1
        self.pending, self.work = [], 0
        self.hot = {result.head.last: self.tree}
        if self.mass >= s.radix:
            self.base, self.begin, self.mass = self.tree, result.head.last, 0

    def open(self, pin, digit):
        require(0 <= digit < self.s.radix, 'unknown native digit')
        hot = self.first if pin.version == self.initial else self.hot.get(pin.version)
        if hot is not None:
            require(hot.root == pin.root, 'wrong hot native root')
            child, path, _ = native(self.s, hot, self.level, digit)
            return child, path, None
        i = bisect_left(self.stops, pin.version)
        require(i < len(self.tables), 'unknown published native clock')
        archived = self.tables[i]
        child, proof = archived.opening(pin, digit)
        return child, proof, archived
