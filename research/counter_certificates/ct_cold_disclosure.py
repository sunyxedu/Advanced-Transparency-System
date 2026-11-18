"""Cold keyed reads against a pinned RFC 9162 root using shared raw intervals."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from typing import Iterable

from packed_digit_runs import require
from rank_page_cover import Directory, split_size


class TreeHash:
    empty = sha256(b'').digest()

    @staticmethod
    def leaf(blob):
        return sha256(b'\x00'+blob).digest()

    @staticmethod
    def join(left, right):
        return sha256(b'\x01'+left+right).digest()


@dataclass(frozen=True)
class Latest:
    key: bytes
    position: int | None


@dataclass(frozen=True)
class Window:
    key: bytes
    start: int
    stop: int


@dataclass(frozen=True)
class Disclosure:
    records: Iterable[bytes]
    siblings: Iterable[bytes]


def intervals(n, questions):
    require(type(n) is int and 0 <= n < 2**64, "checkpoint size")
    spans = []
    for q in questions:
        require(type(q) in (Latest, Window) and type(q.key) is bytes, "query")
        if type(q) is Latest:
            p = q.position
            require(p is None or type(p) is int and 0 <= p < n, "claimed last position")
            a, b = 0 if p is None else p, n
        else:
            a, b = q.start, q.stop
            require(type(a) is int and type(b) is int and 0 <= a <= b <= n, "queried interval")
        if a < b:
            spans.append((a, b))
    merged = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(merged[-1][1], b)
        else:
            merged.append((a, b))
    return merged


def visit(n, spans, outside, inside, join):
    j = 0
    def step(start, size):
        nonlocal j
        while j < len(spans) and spans[j][1] <= start:
            j += 1
        if j == len(spans) or start+size <= spans[j][0]:
            return outside(start, size)
        if size == 1:
            return inside(start)
        left = split_size(size)
        return join(step(start, left), step(start+left, size-left))
    return step(0, n)


class Archive:
    def __init__(self):
        self.records = []
        self.tree = Directory(TreeHash, True)

    def append(self, blob):
        require(type(blob) is bytes, "raw bytes")
        self.tree.append_leaf(TreeHash.leaf(blob))
        self.records.append(blob)

    def prove(self, n, questions):
        spans = intervals(n, questions)
        cut = self.tree.at(n)
        records, siblings = [], []
        if spans:
            visit(n, spans, lambda s, k: siblings.append(cut.subroot(s, k)),
                  lambda i: records.append(self.records[i]), lambda a, b: None)
        return Disclosure(tuple(records), tuple(siblings))


def read(n, root, questions, proof, mapper):
    """Only release answers after authenticating the original root; inputs may be streams."""
    questions = tuple(questions)
    spans = intervals(n, questions)
    require(type(root) is bytes and len(root) == 32 and (n or root == TreeHash.empty), "root")
    require(type(proof) is Disclosure, "disclosure")
    records, siblings, end = iter(proof.records), iter(proof.siblings), object()
    latest, windows, schedule = {}, {}, []
    for i, q in enumerate(questions):
        if type(q) is Latest:
            latest[q.key] = None
        else:
            windows[i] = []
            if q.start < q.stop:
                schedule.extend(((q.start, True, i), (q.stop, False, i)))
    schedule.sort()
    active = defaultdict(set)
    cursor = 0
    def inside(index):
        nonlocal cursor
        while cursor < len(schedule) and schedule[cursor][0] <= index:
            _, enter, i = schedule[cursor]
            selected = active[questions[i].key]
            if enter:
                selected.add(i)
            else:
                selected.remove(i)
            cursor += 1
        blob = next(records, end)
        require(type(blob) is bytes, "missing raw record")
        for label in set(mapper(blob)):
            require(type(label) is bytes, "mapper label")
            if label in latest:
                latest[label] = index, blob
            for i in active.get(label, ()):
                windows[i].append((index, blob))
        return TreeHash.leaf(blob)
    def outside(start, size):
        sibling = next(siblings, end)
        require(type(sibling) is bytes and len(sibling) == 32, "missing sibling")
        return sibling
    if spans:
        require(visit(n, spans, outside, inside, TreeHash.join) == root, "wrong raw root")
    require(next(records, end) is end and next(siblings, end) is end, "unused proof data")
    result = []
    for i, q in enumerate(questions):
        if type(q) is Window:
            result.append(tuple(windows[i]))
        else:
            found = latest[q.key]
            require((None if found is None else found[0]) == q.position, "false latest claim")
            result.append(found)
    return tuple(result)
