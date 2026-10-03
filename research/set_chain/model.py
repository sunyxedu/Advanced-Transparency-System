"""Detached correctness model for set-only historical proofs.

This deliberately retains catalogs and uses Python integer/select operations.
It is not the proposed compact archive, bounded scheduler, raw-log adapter,
wire implementation, signature protocol, or a timing benchmark.
"""
from bisect import bisect_left
from collections import deque
from dataclasses import dataclass
from hashlib import sha256


def number(value):
    if not isinstance(value, int) or not 0 <= value < 1 << 64:
        raise ValueError("integer outside diagnostic profile")
    return value.to_bytes(8, "big")


def digest(tag, *parts):
    data = b"ats-set-chain/model/v1/" + tag + b"\0"
    for part in parts:
        data += number(len(part)) + part
    return sha256(data).digest()


def key(value):
    return digest(b"fixture-key", number(value))


def value(position):
    return digest(b"fixture-value", number(position))


@dataclass(frozen=True)
class Interval:
    start: int
    height: int

    @property
    def mass(self):
        return 1 << self.height

    @property
    def end(self):
        return self.start + self.mass

    def children(self):
        assert self.height > 0
        return (Interval(self.start, self.height - 1),
                Interval(self.start + self.mass // 2, self.height - 1))

    def frame(self):
        return number(self.start) + number(self.height)


def ready(interval, count):
    return interval.end + (interval.mass if interval.height else 0) <= count


def ready_range(start, count):
    """Greedy arithmetic cover; tests use a separate leaf-reduction oracle."""
    if not 0 <= start <= count:
        raise ValueError("invalid ready range")
    result = []
    while start < count:
        height = (count - start).bit_length() - 1
        if start:
            height = min(height, (start & -start).bit_length() - 1)
        while height and not ready(Interval(start, height), count):
            height -= 1
        interval = Interval(start, height)
        result.append(interval)
        start = interval.end
    return tuple(result)


def cover(count):
    return ready_range(0, count)


def anchor_interval(count, position):
    if not 0 <= position < count:
        raise ValueError("anchor outside prefix")
    current = Interval(position, 0)
    height = 1
    while True:
        mass = 1 << height
        candidate = Interval(position - position % mass, height)
        if not ready(candidate, count):
            return current
        current = candidate
        height += 1


def checkpoint(context, count, roots):
    intervals = cover(count)
    if len(intervals) != len(roots):
        raise ValueError("wrong cover length")
    folded = digest(b"empty", context)
    for interval, root in zip(intervals, roots):
        folded = digest(b"fold", context, interval.frame(), folded, root)
    return digest(b"checkpoint", context, number(count), folded)


@dataclass(frozen=True)
class FoldRecord:
    interval: Interval
    root: bytes
    folded: bytes
    previous: int | None


class HistoricalFolds:
    """Persistent fold records; Python object overhead is not a memory result."""
    def __init__(self, context):
        self.context = context
        self.empty = digest(b"empty", context)
        self.records, self.active, self.tails = [], [], [None]
        self.roots = [digest(b"checkpoint", context, number(0), self.empty)]
        self.removed = self.inspected = 0
        self.failed = False

    def advance(self, count, root):
        if self.failed:
            raise ValueError("failed publication")
        if count != len(self.tails):
            raise ValueError("nonconsecutive publication")
        self.failed = True
        valuation = (count & -count).bit_length() - 1
        height = min(valuation, count.bit_length() - 2)
        start = count - (1 << (height + 1)) if height >= 1 else count - 1
        while self.active:
            self.inspected += 1
            if self.records[self.active[-1]].interval.start < start:
                break
            self.active.pop()
            self.removed += 1
        previous = self.active[-1] if self.active else None
        if previous is not None and self.records[previous].interval.end != start:
            raise ValueError("bad publication cut")
        folded = self.records[previous].folded if previous is not None else self.empty
        for interval in ready_range(start, count):
            node_root = root(interval)
            folded = digest(b"fold", self.context, interval.frame(), folded, node_root)
            record = FoldRecord(interval, node_root, folded, previous)
            previous = len(self.records)
            self.records.append(record)
            self.active.append(previous)
        self.tails.append(previous)
        self.roots.append(digest(b"checkpoint", self.context, number(count), folded))
        self.failed = False
        return self.roots[-1]

    def suffix(self, count, start):
        if not 0 <= count < len(self.tails) or not 0 <= start <= count:
            raise ValueError("old fold outside archive")
        current, suffix = self.tails[count], []
        while current is not None:
            record = self.records[current]
            if record.interval.start < start:
                break
            suffix.append(record)
            current = record.previous
        suffix.reverse()
        if (suffix and suffix[0].interval.start != start) or (not suffix and start != count):
            raise ValueError("cut is not an original cover boundary")
        prefix = self.records[current].folded if current is not None else self.empty
        return prefix, tuple(suffix)


def empty_chain(context, label):
    return digest(b"chain-empty", context, label)


def next_chain(context, label, count, previous, position, record):
    return digest(b"chain-step", context, label, number(count), previous,
                  number(position), record)


@dataclass(frozen=True)
class Leaf:
    position: int
    label: bytes
    record: bytes
    count: int
    head: bytes

    def root(self, context):
        if len(self.label) != 32 or len(self.record) != 32 or len(self.head) != 32 or self.count < 1:
            raise ValueError("invalid leaf")
        return digest(b"source-leaf", context, number(self.position), self.label,
                      self.record, number(self.count), self.head)


def geometry(distinct):
    if distinct < 1:
        raise ValueError("empty interval set")
    part = 1 << (2 * distinct - 1).bit_length()
    return part, 2 * part


def endpoints(context, interval, distinct, nonce, label):
    part, _ = geometry(distinct)
    result = digest(b"endpoints", context, interval.frame(), number(nonce), label)
    return (int.from_bytes(result[:8], "big") & (part - 1),
            part + (int.from_bytes(result[8:16], "big") & (part - 1)))


@dataclass(frozen=True)
class SetRoot:
    distinct: int
    nonce: int
    root: bytes

    def frame(self, interval):
        if not 1 <= self.distinct <= interval.mass or len(self.root) != 32:
            raise ValueError("invalid set descriptor")
        return number(self.distinct) + number(self.nonce) + self.root


def branch_root(context, interval, descriptor, left, right):
    if interval.height == 0 or len(left) != 32 or len(right) != 32:
        raise ValueError("invalid branch")
    return digest(b"source-branch", context, interval.frame(),
                  descriptor.frame(interval), left, right)


CELLS_PER_BLOCK = 32  # Tiny diagnostic blocks exercise paths at small fixtures.
BLOCK_BYTES = CELLS_PER_BLOCK // 4


@dataclass(frozen=True)
class CellProof:
    block: int
    data: bytes
    siblings: tuple


def block_hash(context, interval, distinct, nonce, index, data):
    return digest(b"set-block", context, interval.frame(), number(distinct),
                  number(nonce), number(index), data)


def merkle_parent(left, right):
    return digest(b"set-parent", left, right)


def open_cell(context, interval, descriptor, vertex, proof):
    descriptor.frame(interval)
    _, vertices = geometry(descriptor.distinct)
    blocks = max(1, vertices // CELLS_PER_BLOCK)
    if not 0 <= vertex < vertices or proof.block != vertex // CELLS_PER_BLOCK:
        raise ValueError("wrong cell address")
    if len(proof.data) != BLOCK_BYTES or len(proof.siblings) != blocks.bit_length() - 1:
        raise ValueError("wrong block shape")
    packed = int.from_bytes(proof.data, "little")
    if vertices < CELLS_PER_BLOCK and packed >> (2 * vertices):
        raise ValueError("noncanonical padding")
    root = block_hash(context, interval, descriptor.distinct, descriptor.nonce, proof.block, proof.data)
    index = proof.block
    for sibling in proof.siblings:
        if len(sibling) != 32:
            raise ValueError("bad sibling")
        root = merkle_parent(sibling, root) if index & 1 else merkle_parent(root, sibling)
        index >>= 1
    if root != descriptor.root:
        raise ValueError("cell root mismatch")
    return (packed >> (2 * (vertex % CELLS_PER_BLOCK))) & 3


def evaluate(context, interval, descriptor, label, proofs):
    if len(label) != 32 or len(proofs) != 2:
        raise ValueError("wrong assignment opening")
    ends = endpoints(context, interval, descriptor.distinct, descriptor.nonce, label)
    cells = [open_cell(context, interval, descriptor, v, p) for v, p in zip(ends, proofs)]
    side = (cells[0] ^ cells[1]) & 1
    return ends[side], bool(cells[side] & 2)


class EliasFano:
    """Literal packed payload. Select is linear here; no RAM-time claim."""
    def __init__(self, universe, positions):
        if not positions or positions != sorted(set(positions)) or positions[-1] >= universe or positions[0] < 0:
            raise ValueError("invalid representatives")
        self.count = len(positions)
        self.low_width = (universe // self.count).bit_length() - 1
        self.high_length = ((universe - 1) >> self.low_width) + self.count
        self.low_bits = self.high_bits = 0
        for rank, position in enumerate(positions):
            self.low_bits |= (position & ((1 << self.low_width) - 1)) << (rank * self.low_width)
            self.high_bits |= 1 << ((position >> self.low_width) + rank)

    @property
    def bits(self):
        return self.low_width * self.count + self.high_length

    def select(self, rank):
        if not 0 <= rank < self.count:
            raise ValueError("invalid select rank")
        remaining = self.high_bits
        for _ in range(rank):
            remaining &= remaining - 1
        high = (remaining & -remaining).bit_length() - 1 - rank
        low = (self.low_bits >> (rank * self.low_width)) & ((1 << self.low_width) - 1)
        return (high << self.low_width) | low


class Inverse:
    """Literal systematic permutation inverse; forward array is not retained."""
    def __init__(self, length, stride, forward):
        self.length, self.stride = length, stride
        self.width = (length - 1).bit_length()
        self.marks = self.pointers = self.shortcuts = self.build_calls = 0
        seen, back = set(), {}
        for start in range(length):
            if start in seen:
                continue
            cycle, at = [], start
            while at not in seen:
                if not 0 <= at < length:
                    raise ValueError("not a permutation")
                seen.add(at)
                cycle.append(at)
                at = forward(at)
                self.build_calls += 1
            if at != start:
                raise ValueError("not a permutation")
            if len(cycle) >= stride:
                samples = cycle[::stride]
                for previous, current in zip(samples[-1:] + samples[:-1], samples):
                    back[current] = previous
        for at, previous in sorted(back.items()):
            self.marks |= 1 << at
            self.pointers |= previous << (self.shortcuts * self.width)
            self.shortcuts += 1

    @property
    def bits(self):
        return self.length + self.shortcuts * self.width

    def invert(self, target, forward):
        if not 0 <= target < self.length:
            raise ValueError("bad inverse target")
        calls, at = 0, target
        for _ in range(min(self.stride, self.length)):
            if (self.marks >> at) & 1:
                rank = (self.marks & ((1 << at) - 1)).bit_count()
                at = (self.pointers >> (rank * self.width)) & ((1 << self.width) - 1)
                for _ in range(min(self.stride, self.length)):
                    following = forward(at)
                    calls += 1
                    if following == target:
                        return at, calls
                    at = following
                break
            following = forward(at)
            calls += 1
            if following == target:
                return at, calls
            at = following
        raise ValueError("damaged inverse helper")


@dataclass(frozen=True)
class Run:
    entries: tuple  # key-sorted (key, absolute first position).
    chronology: tuple  # entry indices in first-position order; live-only helper.


def merge_runs(left, right):
    entries, lmap, rmap = [], [], []
    left_at = right_at = reads = 0
    while left_at < len(left.entries) or right_at < len(right.entries):
        le = left.entries[left_at] if left_at < len(left.entries) else None
        re = right.entries[right_at] if right_at < len(right.entries) else None
        index = len(entries)
        if re is None or (le is not None and le[0] < re[0]):
            entries.append(le)
            lmap.append(index)
            left_at += 1
            reads += 1
        elif le is None or re[0] < le[0]:
            entries.append(re)
            rmap.append(index)
            right_at += 1
            reads += 1
        else:
            entries.append(le)
            lmap.append(index)
            rmap.append(None)
            left_at += 1
            right_at += 1
            reads += 2
    order = [lmap[i] for i in left.chronology]
    order.extend(rmap[i] for i in right.chronology if rmap[i] is not None)
    return Run(tuple(entries), tuple(order)), reads


class SetTable:
    def __init__(self, context, interval, labels):
        labels = sorted(set(labels))
        self.context, self.interval = context, interval
        self.distinct = len(labels)
        _, vertices = geometry(len(labels))
        for nonce in range(4096):
            edges = [endpoints(context, interval, len(labels), nonce, label) for label in labels]
            adjacency = [[] for _ in range(vertices)]
            for i, edge in enumerate(edges):
                for v in edge:
                    adjacency[v].append(i)
            degrees = [len(row) for row in adjacency]
            queue = deque(v for v, degree in enumerate(degrees) if degree == 1)
            removed, order = set(), []
            while queue:
                at = queue.popleft()
                if degrees[at] != 1:
                    continue
                edge = next(i for i in adjacency[at] if i not in removed)
                removed.add(edge)
                order.append((at, edge))
                for v in edges[edge]:
                    degrees[v] -= 1
                    if degrees[v] == 1:
                        queue.append(v)
            if len(removed) == len(labels):
                break
        else:
            raise RuntimeError("diagnostic seed search exhausted")
        self.nonce, self.trials = nonce, nonce + 1
        self.cells = [0] * vertices
        for at, edge in reversed(order):
            a, b = edges[edge]
            other = b if at == a else a
            orientation = (self.cells[other] & 1) ^ (at == b)
            self.cells[at] = int(orientation) | 2
        self.rehash()
        assignments = [self.forward(label) for label in labels]
        assert len(set(assignments)) == len(labels)
        assert all(self.cells[at] & 2 for at in assignments)

    def rehash(self):
        blocks = max(1, len(self.cells) // CELLS_PER_BLOCK)
        self.data = []
        for i in range(blocks):
            packed = sum(cell << (2 * j) for j, cell in enumerate(self.cells[i * CELLS_PER_BLOCK:(i + 1) * CELLS_PER_BLOCK]))
            self.data.append(packed.to_bytes(BLOCK_BYTES, "little"))
        self.levels = [[block_hash(self.context, self.interval, self.distinct, self.nonce, i, data)
                        for i, data in enumerate(self.data)]]
        while len(self.levels[-1]) > 1:
            row = self.levels[-1]
            self.levels.append([merkle_parent(row[i], row[i + 1]) for i in range(0, len(row), 2)])
        self.descriptor = SetRoot(self.distinct, self.nonce, self.levels[-1][0])

    def forward(self, label):
        ends = endpoints(self.context, self.interval, self.distinct, self.nonce, label)
        return ends[(self.cells[ends[0]] ^ self.cells[ends[1]]) & 1]

    def opening(self, label):
        proofs = []
        for vertex in endpoints(self.context, self.interval, self.distinct, self.nonce, label):
            index = vertex // CELLS_PER_BLOCK
            siblings, at = [], index
            for row in self.levels[:-1]:
                siblings.append(row[at ^ 1])
                at >>= 1
            proofs.append(CellProof(index, self.data[index], tuple(siblings)))
        return tuple(proofs)


@dataclass(frozen=True)
class SourceStep:
    descriptor: SetRoot
    sibling: bytes


@dataclass(frozen=True)
class SourceProof:
    leaf: Leaf
    steps: tuple  # bottom-up


def source_root(context, interval, proof):
    position = proof.leaf.position
    if not interval.start <= position < interval.end or len(proof.steps) != interval.height:
        raise ValueError("source outside interval or wrong height")
    root = proof.leaf.root(context)
    for height, step in enumerate(proof.steps, 1):
        ancestor = Interval(position - position % (1 << height), height)
        if (position >> (height - 1)) & 1:
            root = branch_root(context, ancestor, step.descriptor, step.sibling, root)
        else:
            root = branch_root(context, ancestor, step.descriptor, root, step.sibling)
    return root


@dataclass(frozen=True)
class Exclusion:
    descriptor: SetRoot
    left: bytes
    right: bytes
    query: tuple
    occupant: SourceProof | None
    owner: tuple


@dataclass(frozen=True)
class LeafExclusion:
    leaf: Leaf


def exclusion_root(context, interval, label, proof):
    if interval.height == 0:
        if not isinstance(proof, LeafExclusion) or proof.leaf.position != interval.start or proof.leaf.label == label:
            raise ValueError("false leaf exclusion")
        return proof.leaf.root(context)
    if not isinstance(proof, Exclusion):
        raise ValueError("wrong exclusion shape")
    root = branch_root(context, interval, proof.descriptor, proof.left, proof.right)
    vertex, occupied = evaluate(context, interval, proof.descriptor, label, proof.query)
    if not occupied:
        if proof.occupant is not None or proof.owner:
            raise ValueError("extra occupied-slot material")
    else:
        if proof.occupant is None or proof.occupant.leaf.label == label:
            raise ValueError("missing distinct source owner")
        if source_root(context, interval, proof.occupant) != root:
            raise ValueError("owner not under this interval")
        other, positive = evaluate(context, interval, proof.descriptor, proof.occupant.leaf.label, proof.owner)
        if other != vertex or not positive:
            raise ValueError("wrong owner slot")
    return root


class Node:
    def __init__(self, archive, interval, leaf=None, children=None):
        self.archive, self.interval, self.leaf = archive, interval, leaf
        if leaf is not None:
            self.root = leaf.root(archive.context)
            self.run = Run(((leaf.label, leaf.position),), (0,))
            self.merge_reads = 0
            return
        self.left, self.right = children
        self.run, self.merge_reads = merge_runs(self.left.run, self.right.run)
        self.table = SetTable(archive.context, interval, [label for label, _ in self.run.entries])
        representatives = [self.run.entries[i][1] - interval.start for i in self.run.chronology]
        self.representatives = EliasFano(interval.mass, representatives)
        self.occupied = sum(bool(cell & 2) << i for i, cell in enumerate(self.table.cells))
        self.inverse = Inverse(len(representatives), max(1, interval.height), self.permutation)
        self.root = branch_root(archive.context, interval, self.table.descriptor, self.left.root, self.right.root)

    def permutation(self, index):
        position = self.interval.start + self.representatives.select(index)
        vertex = self.table.forward(self.archive.leaves[position].label)
        return (self.occupied & ((1 << vertex) - 1)).bit_count()

    def source(self, position):
        if not self.interval.start <= position < self.interval.end:
            raise ValueError("source not in node")
        if self.leaf is not None:
            return SourceProof(self.leaf, ())
        child = self.left if position < self.right.interval.start else self.right
        sibling = self.right if child is self.left else self.left
        below = child.source(position)
        return SourceProof(below.leaf, below.steps + (SourceStep(self.table.descriptor, sibling.root),))

    def exclude(self, label):
        if self.leaf is not None:
            return LeafExclusion(self.leaf)
        vertex = self.table.forward(label)
        occupant, owner = None, ()
        if self.table.cells[vertex] & 2:
            rank = (self.occupied & ((1 << vertex) - 1)).bit_count()
            representative, calls = self.inverse.invert(rank, self.permutation)
            assert calls <= min(self.interval.height, len(self.run.entries))
            position = self.interval.start + self.representatives.select(representative)
            occupant = self.source(position)
            owner = self.table.opening(occupant.leaf.label)
        return Exclusion(self.table.descriptor, self.left.root, self.right.root,
                         self.table.opening(label), occupant, owner)


@dataclass(frozen=True)
class Opaque:
    root: bytes


@dataclass(frozen=True)
class Visit:
    descriptor: SetRoot
    left: object
    right: object


@dataclass(frozen=True)
class Query:
    count: int
    position: int | None
    parts: tuple


@dataclass(frozen=True)
class GapQuery:
    count: int
    position: int | None
    prefix: bytes
    parts: tuple


class Archive:
    """Unoptimized reference: all runs/catalogs remain stored deliberately."""
    def __init__(self, context):
        self.context = context
        self.leaves, self.heads, self.nodes, self.postings = [], {}, {}, {}
        self.folds = HistoricalFolds(context)

    def append(self, label, record):
        position = len(self.leaves)
        count, previous = self.heads.get(label, (0, empty_chain(self.context, label)))
        head = next_chain(self.context, label, count + 1, previous, position, record)
        leaf = Leaf(position, label, record, count + 1, head)
        self.leaves.append(leaf)
        self.heads[label] = (count + 1, head)
        self.postings.setdefault(label, []).append(position)
        interval = Interval(position, 0)
        self.nodes[interval] = Node(self, interval, leaf=leaf)
        height = 1
        while (position + 1) % (1 << height) == 0:
            interval = Interval(position + 1 - (1 << height), height)
            self.nodes[interval] = Node(self, interval, children=tuple(self.nodes[i] for i in interval.children()))
            height += 1
        self.folds.advance(position + 1, lambda interval: self.nodes[interval].root)

    def checkpoint(self, count):
        if not 0 <= count <= len(self.leaves):
            raise ValueError("checkpoint outside history")
        return checkpoint(self.context, count, [self.nodes[i].root for i in cover(count)])

    def _anchor(self, count, label):
        if not 0 <= count <= len(self.leaves):
            raise ValueError("query outside history")
        positions = self.postings.get(label, [])
        # Posting ordinal j cannot refer to a source position smaller than j.
        # This cap prevents future appends from inflating old-prefix search.
        end = bisect_left(positions, count, hi=min(count, len(positions)))
        return positions[end - 1] if end else None

    @staticmethod
    def _visit(node, label, anchor):
        interval = node.interval
        if anchor is None or interval.start > anchor:
            return node.exclude(label)
        if interval.end <= anchor:
            return Opaque(node.root)
        if interval.height == 0:
            return node.leaf
        return Visit(node.table.descriptor, Archive._visit(node.left, label, anchor),
                     Archive._visit(node.right, label, anchor))

    def query(self, count, label):
        anchor = self._anchor(count, label)
        return Query(count, anchor, tuple(self._visit(self.nodes[i], label, anchor) for i in cover(count)))

    def gap_query(self, count, label):
        anchor = self._anchor(count, label)
        start = 0 if anchor is None else anchor_interval(count, anchor).start
        prefix, records = self.folds.suffix(count, start)
        parts = tuple(self._visit(self.nodes[record.interval], label, anchor) for record in records)
        return GapQuery(count, anchor, prefix, parts)


def verify_parts(context, label, anchor, intervals, parts):
    if len(parts) != len(intervals):
        raise ValueError("wrong original cover")
    found = []

    def visit(interval, part):
        if anchor is None or interval.start > anchor:
            return exclusion_root(context, interval, label, part)
        if interval.end <= anchor:
            if not isinstance(part, Opaque) or len(part.root) != 32:
                raise ValueError("wrong opaque prefix")
            return part.root
        if interval.height == 0:
            if not isinstance(part, Leaf) or part.position != anchor or part.label != label:
                raise ValueError("wrong anchor")
            found.append(part)
            return part.root(context)
        if not isinstance(part, Visit):
            raise ValueError("wrong anchor path")
        left, right = interval.children()
        return branch_root(context, interval, part.descriptor, visit(left, part.left), visit(right, part.right))

    roots = [visit(interval, part) for interval, part in zip(intervals, parts)]
    if len(found) != (anchor is not None):
        raise ValueError("missing or repeated anchor")
    return roots, found[0] if found else None


def validate_endpoint(count, label, proof):
    if proof.count != count or len(label) != 32 or count < 0:
        raise ValueError("wrong query endpoint")
    if proof.position is not None and not 0 <= proof.position < count:
        raise ValueError("anchor outside prefix")


def verify_latest(context, expected, count, label, proof):
    validate_endpoint(count, label, proof)
    roots, found = verify_parts(context, label, proof.position, cover(count), proof.parts)
    if checkpoint(context, count, roots) != expected:
        raise ValueError("checkpoint mismatch")
    return found


def verify_gap_latest(context, expected, count, label, proof):
    validate_endpoint(count, label, proof)
    start = 0 if proof.position is None else anchor_interval(count, proof.position).start
    intervals = ready_range(start, count)
    roots, found = verify_parts(context, label, proof.position, intervals, proof.parts)
    if len(proof.prefix) != 32 or (start == 0 and proof.prefix != digest(b"empty", context)):
        raise ValueError("wrong prefix fold")
    folded = proof.prefix
    for interval, root in zip(intervals, roots):
        folded = digest(b"fold", context, interval.frame(), folded, root)
    if digest(b"checkpoint", context, number(count), folded) != expected:
        raise ValueError("checkpoint mismatch")
    return found


def verify_chain(context, count, label, anchor, occurrences):
    if anchor is None:
        if occurrences:
            raise ValueError("history for absent key")
        return None
    if len(occurrences) != anchor.count:
        raise ValueError("history count mismatch")
    head, previous = empty_chain(context, label), -1
    for rank, (position, record) in enumerate(occurrences, 1):
        if not previous < position < count or len(record) != 32:
            raise ValueError("noncanonical history")
        head = next_chain(context, label, rank, head, position, record)
        previous = position
    if head != anchor.head or occurrences[-1] != (anchor.position, anchor.record):
        raise ValueError("history chain mismatch")
    return anchor


def verify_history(context, expected, count, label, proof, occurrences):
    anchor = verify_latest(context, expected, count, label, proof)
    return verify_chain(context, count, label, anchor, occurrences)


def verify_gap_history(context, expected, count, label, proof, occurrences):
    anchor = verify_gap_latest(context, expected, count, label, proof)
    return verify_chain(context, count, label, anchor, occurrences)


def exclusion_intervals(count, anchor):
    result = []

    def visit(interval):
        if anchor is None or interval.start > anchor:
            result.append(interval)
        elif interval.start <= anchor < interval.end and interval.height:
            for child in interval.children():
                visit(child)
    for interval in cover(count):
        visit(interval)
    return tuple(result)
