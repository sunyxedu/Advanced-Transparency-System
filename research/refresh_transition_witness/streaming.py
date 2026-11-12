"""Two-phase, bounded-frame refresh verification from a certified old root.

This is an exact diagnostic codec, not a production transport or RAM timing
claim. The caller owns image-boundary certification and per-tick scheduling.
"""

from dataclasses import dataclass, field
import json

import transition as T


class Reader:
    """Read one bounded JSON frame; never materialize the whole witness."""

    def __init__(self, stream, profile, k):
        p = T.validate_profile(profile)
        T.require(type(k) is int and k >= 0)
        b, h, r, w = p[1], p[2], p[3], p[4]
        row_bits = max(1, (k + b).bit_length())
        self.limit = 1024 + 64 * (h + row_bits + w) + 64 * b * (h + row_bits + r + 2)
        self.stream, self.frames, self.max_bytes = stream, 0, 0

    def take(self, tag):
        raw = self.stream.readline(self.limit + 1)
        T.require(raw and len(raw) <= self.limit and raw.endswith(b'\n'), 'missing or oversized frame')
        try:
            frame = json.loads(raw)
        except (ValueError, UnicodeError, RecursionError) as error:
            raise ValueError('invalid frame encoding') from error
        T.fields(frame, ('tag', 'data'))
        T.require(frame['tag'] == tag, 'unexpected frame tag')
        self.frames += 1
        self.max_bytes = max(self.max_bytes, len(raw))
        return frame['data']

    def finish(self):
        T.require(self.stream.read(1) == b'', 'extra frame data')


@dataclass
class Node:
    lo: int
    span: int
    count: int
    root: str
    loaded: bool = False
    visited: bool = False
    row: int | None = None
    lanes: list = field(default_factory=list)


@dataclass
class Lane:
    received: int
    forwarded: int
    size: int
    root: str
    child: Node


@dataclass(frozen=True)
class Result:
    root: str
    old_opened: int
    captures: int
    walk_tokens: int
    continued_edges: int
    seed_reads: int
    cap_hit: bool
    metadata_nodes: int
    received_old_rows: int
    capture_rows: int
    max_buffer_rows: int
    frames: int


class Verifier:
    def __init__(self, profile, k, allocation_boundary, reader):
        self.math = T.Transition(profile, k, allocation_boundary)
        self.profile, self.k = self.math.profile, k
        self.b, self.height = self.profile[1:3]
        self.reader, self.boundary = reader, allocation_boundary
        self.node_count = self.visited = self.opened = 0
        self.receive_rows = self.capture_rows = self.max_rows = self.frames = 0

    def node(self, lo, span, count, root):
        self.node_count += 1
        return Node(lo, span, count, root)

    def take(self, phase, node, lane=None):
        self.frames += 1
        tag = [phase, node.lo, node.span]
        if lane is not None:
            tag.append(lane)
        return self.reader.take(tag)

    def visit(self, node):
        if node.visited:
            return
        self.visited += 1
        T.require(self.visited <= self.math.bound, 'too many visited nodes')
        node.visited = True
        if node.count == 0:
            T.require(node.root == self.math.empty(node.lo, node.span))
            if node.span > 1:
                for j in range(2):
                    lo, span = node.lo + j * node.span // 2, node.span // 2
                    child = self.node(lo, span, 0, self.math.empty(lo, span))
                    node.lanes.append(Lane(0, 0, 0, self.math.buffer([], lo, span), child))
            node.loaded = True
            return
        T.require(T.integer(node.count, 1, self.k))
        data = self.take('body', node)
        self.opened += 1
        if node.span == 1:
            T.fields(data, ('kind', 'row'))
            T.require(data['kind'] == 'leaf' and T.integer(data['row'], 0, self.k - 1))
            T.require(T.digest('leaf', self.profile, node.lo, node.count, data['row']) == node.root)
            node.row, node.loaded = data['row'], True
            return
        T.fields(data, ('kind', 'components'))
        T.require(data['kind'] == 'node' and type(data['components']) is list
                  and len(data['components']) == 2)
        for j, component in enumerate(data['components']):
            T.require(type(component) is list and len(component) == 8)
            received, forwarded, size, root, child_root, seed, values, guards = component
            T.require(T.integer(received, 0, node.count) and T.integer(forwarded, 0, received))
            T.require(T.integer(size, 0, 3 * self.b) and size == received - forwarded)
            T.require(T.is_digest(root) and T.is_digest(child_root))
            nbytes = (size * (self.profile[3] + 1) + 7) // 8
            T.require(all(type(x) is str and len(x) == 2 * nbytes
                          and all(c in '0123456789abcdef' for c in x) for x in (values, guards)))
            if size and self.profile[9] == 'hash':
                T.require(T.integer(seed, 1, (1 << self.profile[4]) - 1) and seed & 1)
            else:
                T.require(type(seed) is int and seed == 0)
            lo, span = node.lo + j * node.span // 2, node.span // 2
            if not size:
                T.require(root == self.math.buffer([], lo, span))
            if not forwarded:
                T.require(child_root == self.math.empty(lo, span))
            child = self.node(lo, span, forwarded, child_root)
            node.lanes.append(Lane(received, forwarded, size, root, child))
        T.require(sum(x.received for x in node.lanes) == node.count)
        T.require(sum(x.size for x in node.lanes) <= 4 * self.b)
        T.require(self.math.body_root(node.lo, node.span, node.count, data['components']) == node.root,
                  'old body does not match root')
        # The certified old-root invariant supplies summary correctness. The
        # authenticated bytes are discarded, not retained in every node.
        node.loaded = True

    def rows(self, data, lane, upper, chronological=False):
        T.require(type(data) is list and len(data) == lane.size)
        result = []
        for pair in data:
            T.require(type(pair) is list and len(pair) == 2)
            T.require(T.integer(pair[0], lane.child.lo, lane.child.lo + lane.child.span - 1))
            T.require(T.integer(pair[1], 0, upper - 1))
            value = tuple(pair)
            T.require(not result or (result[-1][1] < value[1] if chronological else result[-1] < value))
            result.append(value)
        self.max_rows = max(self.max_rows, len(result))
        return result

    def old_buffer(self, node, j):
        lane = node.lanes[j]
        if not lane.size:
            return [], []
        data = self.take('receive', node, j)
        T.fields(data, ('time', 'order'))
        chronological = self.rows(data['time'], lane, self.k, chronological=True)
        order = data['order']
        T.require(type(order) is list and len(order) == lane.size)
        seen, ordered = [False] * lane.size, []
        for at in order:
            T.require(T.integer(at, 0, lane.size - 1) and not seen[at])
            seen[at] = True
            value = chronological[at]
            T.require(not ordered or ordered[-1] < value)
            ordered.append(value)
        T.require(self.math.buffer(ordered, lane.child.lo, lane.child.span) == lane.root,
                  'old buffer does not match root')
        self.receive_rows += lane.size
        return chronological, ordered

    def receive_one(self, node, chronological, ordered):
        """All local row arrays die on return except the one outgoing batch."""
        self.visit(node)
        node.count += len(chronological)
        if node.span == 1:
            node.row = chronological[-1][1]
            return None
        middle = node.lo + node.span // 2
        queues = []
        for j, lane in enumerate(node.lanes):
            old_time, old_order = self.old_buffer(node, j)
            incoming = [x for x in chronological if int(x[0] >= middle) == j]
            incoming_order = [x for x in ordered if int(x[0] >= middle) == j]
            T.require(not incoming or not old_time or old_time[-1][1] < incoming[0][1])
            queues.append((old_time + incoming, T.Transition.merge(old_order, incoming_order)))
            lane.received += len(incoming)
        biggest = int(len(queues[1][0]) > len(queues[0][0]))
        outgoing = None
        if len(queues[biggest][0]) > 2 * self.b:
            time, order = queues[biggest]
            sent = time[:self.b]
            selected = [x for x in order if x[1] <= sent[-1][1]]
            T.require(len(selected) == self.b)
            queues[biggest] = (time[self.b:], [x for x in order if x[1] > sent[-1][1]])
            lane = node.lanes[biggest]
            lane.forwarded += self.b
            outgoing = lane.child, sent, selected
        for lane, (time, order) in zip(node.lanes, queues):
            lane.size = len(time)
            T.require(lane.size == lane.received - lane.forwarded and lane.size <= 3 * self.b)
            lane.root = self.math.buffer(order, lane.child.lo, lane.child.span)
        T.require(sum(x.size for x in node.lanes) <= 4 * self.b)
        return outgoing

    def capture_one(self, node, seeds, cursor):
        if node.span == 1:
            node.root = (T.digest('leaf', self.profile, node.lo, node.count, node.row)
                         if node.count else self.math.empty(node.lo, node.span))
            return cursor
        components = []
        for j, lane in enumerate(node.lanes):
            T.require(lane.forwarded == lane.child.count)
            rows = self.rows(self.take('capture', node, j), lane, self.k + self.b) if lane.size else []
            T.require(self.math.buffer(rows, lane.child.lo, lane.child.span) == lane.root,
                      'capture buffer does not match derived root')
            self.capture_rows += len(rows)
            T.require(cursor < len(seeds))
            component = (lane.received, lane.forwarded, lane.size, lane.root, lane.child.root,
                         *T.summary(rows, seeds[cursor], self.profile))
            cursor += 1
            components.append(component)
        T.require(sum(x.received for x in node.lanes) == node.count)
        node.root = (self.math.body_root(node.lo, node.span, node.count, components)
                     if node.count else self.math.empty(node.lo, node.span))
        return cursor

    def run(self, root, own_rows, tape):
        T.require(T.is_digest(root))
        T.validate_tape(self.profile, self.k, tape)
        T.require(type(own_rows) is list and len(own_rows) == self.b)
        chronological = []
        for i, pair in enumerate(own_rows):
            T.require(type(pair) is list and len(pair) == 2)
            T.require(T.integer(pair[0], 0, (1 << self.height) - 1)
                      and type(pair[1]) is int and pair[1] == self.k + i)
            chronological.append(tuple(pair))
        top = self.node(0, 1 << self.height, self.k, root)
        pending, path = (top, chronological, sorted(chronological)), []
        while pending is not None:
            node, time, order = pending
            path.append(node)
            pending = self.receive_one(node, time, order)
        # Do not retain even the final receive batch through capture.
        del pending, chronological, time, order
        tokens, steps, truncated = 0, 0, False
        for start in path:
            if start.span == 1 or truncated:
                continue
            node = start
            while node is not None and node.span > 1:
                T.require(tokens < len(tape['walks']))
                token = tape['walks'][tokens]
                tokens += 1
                if token < 2:
                    break
                if steps == self.profile[5]:
                    truncated = True
                    break
                steps += 1
                child = node.lanes[token - 2].child
                node = child if child.count or child.lo < self.boundary else None
                if node is not None:
                    self.visit(node)
        cursor, captures, stack = 0, 0, [(top, False)]
        while stack:
            node, done = stack.pop()
            if not done:
                stack.append((node, True))
                stack.extend((lane.child, False) for lane in reversed(node.lanes) if lane.child.visited)
                continue
            cursor = self.capture_one(node, tape['seeds'], cursor)
            captures += 1
        T.require(captures == self.visited and captures <= self.math.bound)
        T.require(self.node_count <= 2 * captures + 1 and top.count == self.k + self.b)
        self.reader.finish()
        return Result(top.root, self.opened, captures, tokens, steps, cursor, truncated,
                      self.node_count, self.receive_rows, self.capture_rows, self.max_rows, self.frames)


def verify(profile, k, old_root, own_rows, tape, reader, expected_new_root=None,
           *, allocation_boundary=0):
    """Return an immutable result; no caller-owned roots, rows or tapes change."""
    result = Verifier(profile, k, allocation_boundary, reader).run(old_root, own_rows, tape)
    if expected_new_root is not None:
        T.require(result.root == expected_new_root, 'computed root differs from claim')
    return result
