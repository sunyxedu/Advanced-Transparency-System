"""A direct hash of every currently ready catalogue with constant online hash work."""

from hashlib import sha256

from compact_manifest_projection import natural
from delayed_run_schedule import Span
from entropy_ready_catalog import History, covered
from external_prefix_caps import decode
from monotone_graph import Reader
from ordered_catalog_receipt import query_packet
from ordered_catalog_splice import Head, Node, parent
from packed_digit_runs import require


EMPTY = sha256(b'ATS-ready-fold-01/empty').digest()


def extend(prior, word):
    return sha256(b'ATS-ready-fold-01/join\0'+prior+word).digest()


def fold(words):
    head = EMPTY
    for word in words:
        head = extend(head, word)
    return head


class PrefixMarks:
    def __init__(self):
        # Original catalogue sizes are unsigned 64-bit integers. A possible next
        # power of two across the last input still fits this auxiliary slot set.
        self.slots = [None] * (4*65)
        self.occupied = self.writes = 0

    @staticmethod
    def _index(target, remaining):
        return 4*(remaining.bit_length()-1)+((target//remaining) % 4)

    def __setitem__(self, key, word):
        target, remaining = key
        slot = self._index(target, remaining)
        if self.slots[slot] is None:
            self.occupied += 1
        self.slots[slot] = (target, word)
        self.writes += 1

    def __getitem__(self, key):
        target, remaining = key
        row = self.slots[self._index(target, remaining)]
        require(row is not None and row[0] == target, 'requested an expired prefix mark')
        return row[1]


class FlatHistory(History):
    def __init__(self):
        super().__init__(short_window=True)
        self.marks = PrefixMarks()
        self.folds = [EMPTY]
        self.hashes = 0

    def _join(self, prior, word):
        self.hashes += 1
        return extend(prior, word)

    def _base(self, target, low):
        if target == low:
            head = EMPTY
        else:
            end = target-low
            before = self.marks[end, 2*low]
            source = Span(target-3*low, low.bit_length())
            cell = self.ready.get(source) or self.prepared[source]
            head = self._join(before, cell.root.head.digest)
        self.marks[target, low] = head

    def _register(self, t, node, announced):
        before = self.hashes
        low = t & -t
        future = t+low
        width = 2*low
        future_low = future & -future
        if future_low >= 2*width:
            if future_low == 2*width:
                self._base(future, future_low)
            source = Span(future-2*width, width.bit_length()-1)
            word = self.ready[source].root.head.digest
            self.marks[future, width] = self._join(self.marks[future, 2*width], word)

        if low <= 2:
            self._base(t, low)
        if low >= 2:
            prior = self.ready[Span(t-2, 0)].root.head.digest
            self.marks[t, 1] = self._join(self.marks[t, 2], prior)
        head = self._join(self.marks[t, 1], node.head.digest)
        require(self.hashes-before <= 5, 'missed the worst-case metadata bound')
        self.folds.append(head)
        return head

    def head(self, t):
        require(0 <= t <= self.time, 'unknown released head')
        return self.folds[t]

    def open(self, t, key, lo, hi, *, latest=False):
        require(0 <= t <= self.time, 'unknown released head')
        return query_packet([self.ready[c].root for c in covered(t)], key, lo, hi, latest=latest)


def receive(pin, t, key, lo, hi, packet, *, latest=False):
    """Recover the ordinary cut headers in order, then bind their left fold to the issued pin."""
    require(type(t) is int and 0 <= t < 1 << 64 and type(pin) is bytes and len(pin) == 32
            and (t != 0 or pin == EMPTY) and type(key) is bytes and 0 <= lo <= hi < 1 << 64,
            'invalid pinned size or original query')
    if lo == hi:
        require(not packet, 'extra evidence for the empty window')
        return []
    tag, keys, bits, flags, words = decode(packet)
    require(tag == b'CATcut01' and type(keys) is list and all(type(k) is bytes for k in keys)
            and all(a < b for a,b in zip(keys,keys[1:])) and type(bits) is int and bits >= 0
            and type(flags) is bytes and len(flags) == (bits+7)//8
            and (not bits%8 or not flags[-1] >> (bits%8)) and type(words) is bytes, 'invalid cut')
    reader = Reader(words)
    index, head = 0, EMPTY
    hits = []
    def coordinate():
        k = natural(reader)
        require(k < len(keys), 'unknown name in native ordered header')
        return keys[k], natural(reader)
    for span in covered(t):
        visit, stack, frontier = [False], [], []
        while visit:
            if visit.pop():
                right = stack.pop()
                stack[-1] = parent(stack[-1], right)
            else:
                require(index < bits, 'truncated native catalogue cut')
                expanded = (flags[index//8] >> (index % 8)) & 1
                index += 1
                if expanded:
                    visit.extend((True, False, False))
                else:
                    n, height, first = natural(reader), natural(reader), coordinate()
                    last = coordinate() if n > 1 else first
                    node = Node(Head(n, height, first, last, reader.take(32)))
                    stack.append(node)
                    frontier.append(node.head)
        root, = stack
        require(root.head.n == span.width and root.head.height <= span.height+1, 'wrong catalogue span')
        head = extend(head, root.head.digest)
        for h in reversed(frontier) if latest else frontier:
            if h.hi < (key, lo) or h.lo >= (key, hi):
                continue
            require(h.n == 1 and h.lo[0] == key and lo <= h.lo[1] < hi, 'unopened requested range')
            hits.append((h.lo[1], h.body))
            if latest:
                break
    reader.done()
    require(index == bits and head == pin and all(a[0] < b[0] for a,b in zip(hits,hits[1:])),
            'mismatched pin, extra catalogue data or overlapping results')
    return hits[-1:] if latest else hits
