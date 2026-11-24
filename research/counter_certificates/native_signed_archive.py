"""Historical proof generation on unchanged VIndex Patricia nodes in the balanced synthetic source."""

from bisect import bisect_right
from collections import Counter
from struct import Struct

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from native_archive_orbit import boundaries
from packed_digit_runs import require
from vindex_external_audit import mpt_join, mpt_leaf, split
from vindex_history import leaf


STAMP = Struct('>Q')
PREFIX = b'example.org/native/'


def layout(height):
    n = 1 << height
    keys = [PREFIX + format(i, '0' + str(height) + 'b').encode() for i in range(n)]
    bits = [None] + [8 * (len(PREFIX) + height - j) + 7 for j in range(1, height + 1)]
    for j in range(1, height + 1):
        for start in range(0, n, 1 << j):
            require(split(keys[start], keys[start + (1 << j) - 1]) == bits[j], 'unbalanced genuine Patricia split')
    return keys, bits


def temporal(rows, date):
    pos = bisect_right(rows, date, key=lambda p: p[0]) - 1
    require(pos >= 0, 'historical leaf or native label used before its birth')
    return rows[pos]


class Issued:
    """Compute one old snapshot per real source batch and intern updates by unchanged native address."""

    def __init__(self, height):
        self.keys, self.bits = layout(height)
        self.h = height
        n = len(self.keys)
        self.hist = [[[] for _ in range(n >> j)] for j in range(height + 1)]
        self.current = [[None] * (n >> j) for j in range(height + 1)]
        self.posts = [[] for _ in range(n)]
        self.stack = [[] for _ in range(n)]
        self.raw = []
        self.size = 0
        self.stats = Counter()

    def _push(self, stack, word, kind):
        level = 0
        while stack and stack[-1][0] == level:
            word = TreeHash.join(stack.pop()[1], word)
            self.stats[kind] += 1
            level += 1
        stack.append((level, word))

    def _close(self, stack, kind):
        value = stack[-1][1]
        for _, left in reversed(stack[:-1]):
            value = TreeHash.join(left, value)
            self.stats[kind] += 1
        return value

    def append(self, rows, emitted):
        changed = set()
        prev = self.size
        for p, (body, slot) in enumerate(zip(rows, emitted, strict=True), prev):
            require(slot not in changed and 0 <= slot < len(self.keys), 'expected at most one update per slot and cut')
            changed.add(slot)
            self._push(self.raw, TreeHash.leaf(body), 'raw_carries')
            self._push(self.stack[slot], leaf(p), 'posting_carries')
            self.stats['raw_leaves'] += 1
            self.stats['posting_leaves'] += 1
            self.posts[slot].append(p)
        self.size += len(rows)
        for slot in changed:
            value = self._close(self.stack[slot], 'posting_folds')
            head = mpt_leaf(self.keys[slot], value)
            self.stats['map_leaves'] += 1
            self.current[0][slot] = head
            self.hist[0][slot].append((self.size, head, value, self.posts[slot][-1]))
        for j in range(1, self.h + 1):
            changed = {i // 2 for i in changed}
            for i in changed:
                left, right = self.current[j - 1][2*i:2*i+2]
                head = mpt_join(self.bits[j], left, right)
                self.stats['map_root' if j == self.h else 'map_proper'] += 1
                self.current[j][i] = head
                birth = max(self.hist[j-1][v][-1][-1] for v in (2*i, 2*i+1))
                self.hist[j][i].append((self.size, head, birth))
        return self.current[self.h][0], self._close(self.raw, 'issued_raw_folds')

    def leaf_tape(self):
        return [b''.join(STAMP.pack(date) + h + value for date, h, value, _ in row) for row in self.hist[0]]

    def interior_tape(self, levels):
        return [[j, [b''.join(STAMP.pack(date) + h for date, h, _ in row) for row in self.hist[j]]] for j in levels]


class Tape:
    def __init__(self, raw, words):
        self.raw, self.words = raw, words
        self.stride = 8 + 32 * words
        require(len(raw) % self.stride == 0, 'partial archive entry')

    def at(self, date):
        # The public write calendar is not needed in RAM; this persisted timeline is searchable.
        a, b = 0, len(self.raw) // self.stride
        while a < b:
            mid = (a + b) // 2
            if STAMP.unpack_from(self.raw, mid * self.stride)[0] <= date:
                a = mid + 1
            else:
                b = mid
        require(a > 0, 'missing primitive or old hash')
        start = (a - 1) * self.stride + 8
        return self.raw[start:start + self.words * 32]


class Provider:
    def __init__(self, height, primitive, retained):
        self.keys, self.bits = layout(height)
        self.h = height
        self.leaves = [Tape(raw, 2) for raw in primitive]
        self.internal = {j: [Tape(raw, 1) for raw in rows] for j, rows in retained}
        require(len(self.leaves) == 1 << height and all(
            0 < j < height and len(v) == 1 << (height - j) for j, v in self.internal.items()), 'invalid native archive shape')

    def issue(self, date, selected):
        stats = Counter()
        def fetch(j, i):
            if j == 0:
                stats['hidden_leaf_reads'] += 1
                return self.leaves[i].at(date)[:32]
            stored = self.internal.get(j)
            if stored is not None:
                stats['cached_native_reads'] += 1
                return stored[i].at(date)
            stats['extra_joins'] += 1
            return mpt_join(self.bits[j], fetch(j - 1, 2*i), fetch(j - 1, 2*i+1))
        sides = tuple(fetch(j,i) for j,i in sorted(boundaries(self.h, selected)))
        values = tuple(self.leaves[i].at(date)[32:] for i in selected)
        stats['answer_leaf_reads'] = len(values)
        return values, sides, stats


def unpack_proof(keys, bits, selected, values, sides):
    """Recover the old native root and *every stock point-proof byte* inside the transaction."""
    h = len(bits) - 1
    targets = tuple(selected)
    require(len(targets) == len(set(targets)) == len(values), 'duplicate or omitted target')
    addresses = sorted(boundaries(h, targets))
    require(len(addresses) == len(sides), 'incomplete native frontier')
    table = dict(zip(addresses, sides, strict=True))
    for i, v in zip(targets, values, strict=True):
        table[0,i] = mpt_leaf(keys[i], v)
    active = set(targets)
    client = 0
    for j in range(1, h+1):
        active = {i//2 for i in active}
        for i in active:
            table[j,i] = mpt_join(bits[j], table[j-1,2*i], table[j-1,2*i+1])
            client += 1
    paths = [b''.join(varint(bits[j+1]) + table[j,(slot >> j)^1] for j in range(h)) for slot in targets]
    return table[h,0], tuple(paths), client
