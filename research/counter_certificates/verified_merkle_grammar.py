"""Normalize an untouched RFC root into a searchable grammar of its exact, distinct subtrees."""

from dataclasses import dataclass

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_history import uint, digest


MAGIC = b"RFDAG001"


def _interned_tree(rows):
    """All permanent carries and the final right fold belong to the original RFC tree."""
    table, nodes, peaks = {}, [], []

    def intern(term):
        i = table.get(term)
        if i is None:
            i = len(nodes)
            table[term] = i
            nodes.append(term)
        return i

    for raw in rows:
        require(type(raw) is bytes, "invalid original record")
        height, node = 0, intern(raw)
        while peaks and peaks[-1][0] == height:
            node = intern((peaks.pop()[1], node))
            height += 1
        peaks.append((height, node))
    if peaks:
        root = peaks.pop()[1]
        while peaks:
            root = intern((peaks.pop()[1], root))
        require(root == len(nodes) - 1, "original root must be the last term")
    return nodes


def encodings(rows):
    """Produce both whole-source wires for a size already bound by the original checkpoint."""
    rows = tuple(rows)
    literal = bytearray(MAGIC + b"R")
    for row in rows:
        require(type(row) is bytes, "invalid raw entry")
        literal.extend(varint(len(row)))
        literal.extend(row)
    nodes = _interned_tree(rows)
    grammar = bytearray(MAGIC + b"G" + varint(len(nodes)))
    for term in nodes:
        if type(term) is bytes:
            grammar.extend(b"L" + varint(len(term)))
            grammar.extend(term)
        else:
            older, younger = term
            grammar.extend(b"B" + varint(older) + varint(younger))
    return bytes(literal), bytes(grammar)


def _read_nodes(size, wire):
    r = Reader(wire)
    require(r.take(len(MAGIC)) == MAGIC, "wrong original-source format")
    mode = r.take(1)
    if mode == b"R":
        nodes = _interned_tree(r.take(natural(r)) for _ in range(size))
    else:
        require(mode == b"G", "unknown original-source format")
        total = natural(r)
        require(total <= max(0, 2 * size - 1) and total <= len(wire) - r.at,
                "too many original source terms")
        nodes, unique, used = [], set(), set()
        for i in range(total):
            op = r.take(1)
            if op == b"L":
                term = r.take(natural(r))
            else:
                require(op == b"B", "unknown original source term")
                term = natural(r), natural(r)
                require(max(term) < i, "non-topological original source terms")
                used.update(term)
            require(term not in unique, "duplicate original source term")
            unique.add(term)
            nodes.append(term)
        require(len(used) == max(0, total - 1), "detached original source term")
    r.done()
    return nodes


@dataclass
class Source:
    size: int
    nodes: list
    widths: list
    hashes: list
    labels: dict
    domain: object

    def original_root(self, stop):
        """Reconstruct any protected original head for comparison with its independent external signature."""
        require(uint(stop) and stop <= self.size, "outside authenticated source")
        if not stop:
            return self.domain.empty
        parents = []
        i = len(self.nodes) - 1
        while stop != self.widths[i]:
            a, b = self.nodes[i]
            if stop <= self.widths[a]:
                i = a
            else:
                parents.append(self.hashes[a])
                stop -= self.widths[a]
                i = b
        result = self.hashes[i]
        for parent in reversed(parents):
            result = self.domain.join(parent, result)
        return result

    def column(self, key):
        """Prepare one key over all past windows of this independently reconstructed source."""
        require(type(key) is bytes, "invalid query key")
        counts, jumps = [], []
        for i, term in enumerate(self.nodes):
            if type(term) is bytes:
                count = int(key in self.labels[term])
                jump = (i, 0)
            else:
                left, right = term
                count = counts[left] + counts[right]
                if counts[left] and counts[right]:
                    jump = i, 0
                elif counts[left]:
                    jump = jumps[left]
                else:
                    target, offset = jumps[right]
                    jump = target, self.widths[left] + offset
            counts.append(count)
            jumps.append(jump)
        return Column(self, counts, jumps)


def verify(size, root, wire, project, *, domain=TreeHash):
    """Check the original root before interpreting unique raw bodies with the verifier's stateless mapper."""
    require(uint(size) and digest(root), "invalid original checkpoint")
    nodes = _read_nodes(size, wire)
    widths, hashes, bodies = [], [], []
    for term in nodes:
        if type(term) is bytes:
            value, width = domain.leaf(term), 1
            bodies.append(term)
        else:
            a, b = term
            width = widths[a] + widths[b]
            require(width <= size and widths[a] == split_size(width), "term is not an original RFC split")
            value = domain.join(hashes[a], hashes[b])
        widths.append(width)
        hashes.append(value)
    actual = hashes[-1] if nodes else domain.empty
    require(actual == root and (widths[-1] if nodes else 0) == size, "different original checkpoint")
    labels = {}
    for raw, keys in zip(bodies, project(bodies) if bodies else (), strict=True):
        normalized = frozenset(keys)
        require(all(type(k) is bytes for k in normalized), "invalid mapper key")
        labels[raw] = normalized
    return Source(size, nodes, widths, hashes, labels, domain)


@dataclass
class Column:
    source: Source
    counts: list
    jumps: list

    def _range(self, lo, hi):
        require(uint(lo) and uint(hi) and lo <= hi <= self.source.size, "outside authenticated history")

    def rank(self, stop):
        self._range(0, stop)
        i, result = len(self.source.nodes) - 1, 0
        while stop:
            if stop == self.source.widths[i]:
                return result + self.counts[i]
            left, right = self.source.nodes[i]
            width = self.source.widths[left]
            if stop <= width:
                i = left
            else:
                result += self.counts[left]
                i, stop = right, stop - width
        return result

    def select(self, ordinal):
        require(uint(ordinal) and self.counts and ordinal < self.counts[-1], "outside key postings")
        i, at = len(self.source.nodes) - 1, 0
        while type(self.source.nodes[i]) is not bytes:
            left, right = self.source.nodes[i]
            if ordinal < self.counts[left]:
                i = left
            else:
                ordinal -= self.counts[left]
                at, i = at + self.source.widths[left], right
        return at, self.source.nodes[i]

    def latest(self, lo, hi):
        self._range(lo, hi)
        count = self.rank(hi)
        if count == self.rank(lo):
            return None
        return self.select(count - 1)

    def history(self, lo, hi):
        self._range(lo, hi)
        stack = [(len(self.source.nodes) - 1, 0)] if lo < hi else []
        while stack:
            i, at = stack.pop()
            end = at + self.source.widths[i]
            if not self.counts[i] or end <= lo or at >= hi:
                continue
            if lo <= at and end <= hi:
                i, delta = self.jumps[i]
                at += delta
            term = self.source.nodes[i]
            if type(term) is bytes:
                yield at, term
            else:
                left, right = term
                stack.append((right, at + self.source.widths[left]))
                stack.append((left, at))
