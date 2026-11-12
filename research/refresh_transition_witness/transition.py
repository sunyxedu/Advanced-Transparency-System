"""Root-only FIFO/refresh transition diagnostic with trusted image control.

No reference-engine import, current tree, row log, or source helper is used.
The JSON/SHA-256 and Python containers are diagnostic encodings, not a secure
parameter choice, streaming wire codec, or measured word-RAM implementation.
"""

from dataclasses import dataclass, field
from hashlib import sha256
import json


def require(condition, message='invalid transition witness'):
    if not condition:
        raise ValueError(message)


def integer(x, low, high):
    return type(x) is int and low <= x <= high


def fields(value, names):
    require(type(value) is dict and set(value) == set(names))


def digest(*values):
    return sha256(json.dumps(values, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def is_digest(value):
    return type(value) is str and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def array_root(values, domain):
    n = len(values)
    size = 1 << max(0, (n - 1).bit_length()) if n else 1
    layer = [digest('item', domain, i, values[i]) if i < n
             else digest('padding', domain, i) for i in range(size)]
    while len(layer) > 1:
        layer = [digest('branch', domain, layer[i], layer[i + 1])
                 for i in range(0, len(layer), 2)]
    return digest('array', domain, n, layer[0])


def summary(rows, seed, profile):
    """Independent byte-wise packing of the reference's guarded fingerprints."""
    if not rows:
        return (0, '', '')
    r, w = profile[3:5]
    stride = r + 1
    size = (len(rows) * stride + 7) // 8
    values, guards = bytearray(size), bytearray(size)
    exact = profile[9] == 'exact'
    for i, (slot, _) in enumerate(rows):
        fingerprint = slot if exact else ((slot * seed) & ((1 << w) - 1)) >> (w - r)
        # The diagnostic deliberately makes no unit-cost claim for this loop.
        for bit in range(r):
            at = i * stride + bit
            values[at // 8] |= ((fingerprint >> bit) & 1) << (at % 8)
        at = i * stride
        guards[at // 8] |= 1 << (at % 8)
    return (0 if exact else seed, values.hex(), guards.hex())


def validate_profile(profile):
    require(type(profile) in (tuple, list) and len(profile) == 10)
    arity, b, height, r, w, cap, sigma, mode, width, encoding = profile
    require(arity == 2 and integer(height, 3, 1024))
    require(type(w) is int and w >= max(8, height + 1) and w & (w - 1) == 0)
    require(integer(b, 2, height) and integer(r, 1, w - 1))
    require(type(cap) is int and cap >= 0 and type(sigma) is int and sigma >= 0)
    require(mode in ('uniform', 'mechanism') and type(width) is int and width >= height)
    require(encoding in ('hash', 'exact') and (encoding != 'exact' or r == height))
    return tuple(profile)


def validate_tape(profile, k, tape):
    fields(tape, ('tag', 'walks', 'seeds'))
    b, height, w, cap = profile[1], profile[2], profile[4], profile[5]
    edges = min(height * height, cap)
    require(tape['tag'] == [list(profile), [k, k + b]])
    require(type(tape['walks']) is list and len(tape['walks']) == height + edges + 1)
    require(type(tape['seeds']) is list and len(tape['seeds']) == 2 * (height + edges))
    require(all(integer(x, 0, 3) for x in tape['walks']))
    require(all(integer(x, 1, (1 << w) - 1) and x & 1 for x in tape['seeds']))


@dataclass
class Node:
    lo: int
    span: int
    count: int
    root: str
    kind: str
    row: int | None = None
    lanes: list = field(default_factory=list)
    old_opened: bool = False
    visited: bool = False


@dataclass
class Lane:
    received: int
    forwarded: int
    time: list
    ordered: list
    child: Node


@dataclass(frozen=True)
class Result:
    root: str
    old_opened: int
    old_pending_rows: int
    captures: int
    walk_tokens: int
    continued_edges: int
    seed_reads: int
    cap_hit: bool


class Transition:
    """Temporary scratch for one batch; the caller retains only its result."""

    def __init__(self, profile, k, allocation_boundary=0):
        self.profile = validate_profile(profile)
        require(type(k) is int and k >= 0)
        self.k, self.b, self.height = k, profile[1], profile[2]
        require(integer(allocation_boundary, 0, min(k, 1 << self.height)))
        self.allocation_boundary = allocation_boundary
        self.bound = self.height + profile[5] + 1
        self.opened, self.old_rows = [], 0

    def empty(self, lo, span):
        return digest('empty', self.profile, lo, span)

    def buffer(self, rows, lo, span):
        return array_root(rows, ('buffer', self.profile, lo, span))

    def body_root(self, lo, span, count, components):
        directory = array_root(components, ('directory', self.profile, lo, span))
        return digest('node', self.profile, lo, span, count, directory)

    def parse(self, frame, lo, span, count, expected):
        require(type(frame) is dict and 'kind' in frame and is_digest(expected))
        if count == 0:
            fields(frame, ('kind',))
            require(frame['kind'] == 'empty' and expected == self.empty(lo, span))
            return Node(lo, span, 0, expected, 'empty')
        require(integer(count, 1, self.k) and expected != self.empty(lo, span))
        if frame['kind'] == 'opaque':
            fields(frame, ('kind',))
            return Node(lo, span, count, expected, 'opaque')
        node = Node(lo, span, count, expected, 'open', old_opened=True)
        self.opened.append(node)
        require(len(self.opened) <= self.bound, 'too many opened nodes')
        if span == 1:
            fields(frame, ('kind', 'row'))
            require(frame['kind'] == 'leaf' and integer(frame['row'], 0, self.k - 1))
            node.row = frame['row']
            require(digest('leaf', self.profile, lo, count, node.row) == expected)
            return node
        fields(frame, ('kind', 'lanes'))
        require(frame['kind'] == 'node' and type(frame['lanes']) is list and len(frame['lanes']) == 2)
        components = []
        for j, lane in enumerate(frame['lanes']):
            fields(lane, ('component', 'time', 'order', 'next'))
            comp = lane['component']
            require(type(comp) is list and len(comp) == 8)
            received, forwarded, m, buffer, child, seed, values, guards = comp
            require(integer(received, 0, count) and integer(forwarded, 0, received))
            require(integer(m, 0, 3 * self.b) and m == received - forwarded)
            require(is_digest(buffer) and is_digest(child))
            require(type(seed) is int and type(values) is str and type(guards) is str)
            require(type(lane['time']) is list and len(lane['time']) == m)
            child_lo, child_span = lo + j * (span // 2), span // 2
            chronological = []
            for pair in lane['time']:
                require(type(pair) is list and len(pair) == 2)
                require(integer(pair[0], child_lo, child_lo + child_span - 1))
                require(integer(pair[1], 0, self.k - 1))
                require(not chronological or chronological[-1][1] < pair[1])
                chronological.append(tuple(pair))
            order = lane['order']
            require(type(order) is list and len(order) == m)
            seen, ordered = [False] * m, []
            for at in order:
                require(integer(at, 0, m - 1) and not seen[at])
                seen[at] = True
                value = chronological[at]
                require(not ordered or ordered[-1] < value)
                ordered.append(value)
            if m and self.profile[9] == 'hash':
                require(integer(seed, 1, (1 << self.profile[4]) - 1) and seed & 1)
            else:
                require(seed == 0)
            require(self.buffer(ordered, child_lo, child_span) == buffer)
            require(summary(ordered, seed, self.profile) == (seed, values, guards))
            descendant = self.parse(lane['next'], child_lo, child_span, forwarded, child)
            node.lanes.append(Lane(received, forwarded, chronological, ordered, descendant))
            self.old_rows += m
            components.append(comp)
        require(sum(lane.received for lane in node.lanes) == count)
        require(sum(len(lane.time) for lane in node.lanes) <= 4 * self.b)
        require(self.body_root(lo, span, count, components) == expected)
        return node

    def access(self, node):
        require(node.kind != 'opaque', 'missing required old node')
        if node.kind == 'empty':
            node.kind = 'open'
            if node.span > 1:
                for j in range(2):
                    lo, span = node.lo + j * (node.span // 2), node.span // 2
                    child = Node(lo, span, 0, self.empty(lo, span), 'empty')
                    node.lanes.append(Lane(0, 0, [], [], child))
        node.visited = True

    @staticmethod
    def merge(old, incoming):
        out, left, right = [], 0, 0
        while left < len(old) or right < len(incoming):
            if right == len(incoming) or (left < len(old) and old[left] < incoming[right]):
                out.append(old[left])
                left += 1
            else:
                out.append(incoming[right])
                right += 1
        return out

    def receive(self, node, chronological, ordered, path):
        self.access(node)
        path.append(node)
        node.count += len(chronological)
        if node.span == 1:
            node.row = chronological[-1][1]
            return
        middle = node.lo + node.span // 2
        for j, lane in enumerate(node.lanes):
            incoming = [pair for pair in chronological if int(pair[0] >= middle) == j]
            incoming_order = [pair for pair in ordered if int(pair[0] >= middle) == j]
            require(not incoming or not lane.time or lane.time[-1][1] < incoming[0][1])
            lane.time.extend(incoming)
            lane.received += len(incoming)
            lane.ordered = self.merge(lane.ordered, incoming_order)
        j = int(len(node.lanes[1].time) > len(node.lanes[0].time))
        lane = node.lanes[j]
        if len(lane.time) > 2 * self.b:
            outgoing, lane.time = lane.time[:self.b], lane.time[self.b:]
            # Strict chronological row order makes a row cutoff an independent
            # implementation of the producer's per-entry marking algorithm.
            cutoff = outgoing[-1][1]
            selected = [pair for pair in lane.ordered if pair[1] <= cutoff]
            lane.ordered = [pair for pair in lane.ordered if pair[1] > cutoff]
            require(len(selected) == self.b)
            lane.forwarded += self.b
            self.receive(lane.child, outgoing, selected, path)

    def run(self, root, own_rows, tape, witness):
        require(is_digest(root))
        validate_tape(self.profile, self.k, tape)
        require(type(own_rows) is list and len(own_rows) == self.b)
        chronological = []
        for i, pair in enumerate(own_rows):
            require(type(pair) is list and len(pair) == 2)
            require(integer(pair[0], 0, (1 << self.height) - 1) and pair[1] == self.k + i
                    and type(pair[1]) is int)
            chronological.append(tuple(pair))
        # Top-batch sorting is O(b log b) once, absorbed by O(bH); old node
        # buffers use verified permutations and linear merges, never sorting.
        top = self.parse(witness, 0, 1 << self.height, self.k, root)
        path = []
        self.receive(top, chronological, sorted(chronological), path)
        tokens, steps, truncated = 0, 0, False
        for start in path:
            if start.span == 1 or truncated:
                continue
            node = start
            while node is not None and node.span > 1:
                require(tokens < len(tape['walks']))
                token = tape['walks'][tokens]
                tokens += 1
                if token < 2:
                    break
                if steps == self.profile[5]:
                    truncated = True
                    break
                steps += 1
                child = node.lanes[token - 2].child
                node = child if child.count or child.lo < self.allocation_boundary else None
                if node is not None:
                    self.access(node)
        require(all(node.visited for node in self.opened), 'unused genuine old node')
        seed_cursor, captures = 0, 0

        def capture(node):
            nonlocal seed_cursor, captures
            require(node.visited)
            captures += 1
            if node.span == 1:
                node.root = (digest('leaf', self.profile, node.lo, node.count, node.row)
                             if node.count else self.empty(node.lo, node.span))
                return node.root
            components = []
            for lane in node.lanes:
                child = lane.child
                if child.visited:
                    capture(child)
                require(lane.forwarded == child.count)
            # All children must precede either parent's seed, matching the
            # original complete-node postorder, not a lane-by-lane traversal.
            for lane in node.lanes:
                child = lane.child
                m = len(lane.time)
                require(m == lane.received - lane.forwarded and m <= 3 * self.b)
                require(seed_cursor < len(tape['seeds']))
                seed = tape['seeds'][seed_cursor]
                seed_cursor += 1
                components.append((lane.received, lane.forwarded, m,
                    self.buffer(lane.ordered, child.lo, child.span), child.root,
                    *summary(lane.ordered, seed, self.profile)))
            require(sum(len(lane.time) for lane in node.lanes) <= 4 * self.b)
            require(sum(lane.received for lane in node.lanes) == node.count)
            node.root = (self.body_root(node.lo, node.span, node.count, components)
                         if node.count else self.empty(node.lo, node.span))
            return node.root

        result = capture(top)
        require(captures <= self.bound and top.count == self.k + self.b)
        return Result(result, len(self.opened), self.old_rows, captures, tokens,
                      steps, seed_cursor, truncated)


def verify(profile, k, old_root, own_rows, tape, witness, expected_new_root=None,
           *, allocation_boundary=0):
    """A failed call never changes any caller-owned root, tape or witness."""
    result = Transition(profile, k, allocation_boundary).run(old_root, own_rows, tape, witness)
    if expected_new_root is not None:
        require(result.root == expected_new_root, 'computed root differs from claim')
    return result
