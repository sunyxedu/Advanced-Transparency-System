"""Preemptible posting-block merges priced from the two already published children."""

from collections import Counter, deque
from dataclasses import dataclass
from heapq import merge
from struct import pack

from check_skew_page_authentication import HashLedger, NIL, PositionProof, SkewArchive, verify_position
from delayed_run_schedule import Span, locate, promotion
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import query_packet, verify_query
from ordered_catalog_splice import aligned_end, parent
from packed_digit_runs import require
from posting_block_catalog import Cell, rank_order


def merge_steps(left, right):
    """Each yield accounts for one scan, a slot placement or a genuine native join."""
    pieces = deque()
    for start, node in merge(left.pieces, right.pieces, key=rank_order):
        yield 'scan'
        key = node.head.lo[0]
        while pieces:
            prior, sibling = pieces[-1]
            width = node.head.n
            if (sibling.head.lo[0] != key or sibling.head.n != width
                    or prior + width != start or prior % (2*width)):
                break
            pieces.pop()
            start, node = prior, parent(sibling, node)
            yield 'pure'
        pieces.append((start, node))

    stack, boundaries = deque(), deque()
    extent, previous = 0, None
    for _, node in pieces:
        width = 1 << node.head.height
        extent = aligned_end(extent, node.head.height)
        start = extent - width
        if previous is not None:
            cut = (previous ^ start).bit_length()
            while boundaries and boundaries[-1] < cut:
                rightmost = stack.pop()
                stack[-1] = parent(stack[-1], rightmost)
                boundaries.pop()
                yield 'upper'
            require(not boundaries or boundaries[-1] > cut, 'repeated dyadic split')
            boundaries.append(cut)
        stack.append(node)
        previous = start
        yield 'place'
    while len(stack) > 1:
        rightmost = stack.pop()
        stack[-1] = parent(stack[-1], rightmost)
        yield 'upper'
    root = stack.pop()
    require(root.head.height == (extent-1).bit_length()
            and root.head.height <= (root.head.n-1).bit_length()+1, 'catalogue height mismatch')
    return Cell(root, pieces)


def covered(t):
    """The public maximal ready intervals in [0,t), in chronological order."""
    result = []
    start = 0
    while start < t:
        span = locate(t, t, start)
        require(span.start == start, 'nonpartitioning ready intervals')
        result.append(span)
        start += span.width
    return result


@dataclass(frozen=True, slots=True)
class Announcement:
    ordinal: int
    singleton: bytes
    promotion: bytes

    def encode(self):
        require(len(self.singleton) == 32 and len(self.promotion) in (0, 32),
                'invalid announcement digests')
        return b'ATS-ready-posting-01'+pack('>Q', self.ordinal)+self.singleton+self.promotion


@dataclass(slots=True)
class Job:
    span: Span
    window: int
    budget: int
    steps: object
    used: int = 0
    result: object = None


class History:
    def __init__(self, *, short_window=False):
        self.short_window = short_window
        self.prepared = {}
        self.time = 0
        self.counts = Counter()
        self.ready = {}
        self.archive = SkewArchive(HashLedger())
        self.jobs = {}
        self.active = 0
        self.unit, self.reserved = 1, 0

    def _start(self, end, width):
        if end < width:
            return
        height = width.bit_length()-1
        span = Span(end-width, height)
        left, right = (self.ready[x] for x in span.halves())
        # p scans, p-z pure joins, z placements, z-1 upper joins and one termination.
        budget = 3*(len(left.pieces)+len(right.pieces))
        window = width//8 if self.short_window and width >= 8 else max(1, width//4)
        if window > self.unit:
            self.reserved *= window//self.unit
            self.unit = window
        require(height not in self.jobs, 'overlapping reservations at one scale')
        self.reserved += budget*(self.unit//window)
        self.jobs[height] = Job(span, window, budget, merge_steps(left, right))
        self.active |= 1 << height

    def _complete(self, span):
        job = self.jobs.pop(span.height)
        require(job.span == span and job.result is not None, 'missed the reserved merge deadline')
        self.reserved -= job.budget*(self.unit//job.window)
        self.prepared[span] = job.result

    def _register(self, t, node, announced):
        return self.archive.append(Announcement(t-1, node.head.digest, announced))

    def append(self, node):
        """Return one tick's join/scan/dispatch prices. The previous source phase stays queryable."""
        require(node.head.n == 1, 'requires one source-authorized original occurrence')
        t = self.time + 1
        last = t-1
        if last > 0 and last % 2 == 0:
            self._start(last, 2)
        if last > 0:
            quarter = last & -last
            # last/quarter == 1 modulo 4 exactly at a size-4*quarter service start.
            if (last//quarter) % 4 == 1:
                self._start(last-quarter, 4*quarter)
        quota = (self.reserved + self.unit-1)//self.unit
        prices = Counter()
        remaining = quota
        while self.active and remaining:
            remaining -= 1
            bit = self.active & -self.active
            job = self.jobs[bit.bit_length()-1]
            job.used += 1
            require(job.used <= job.budget, 'actual job exceeded its causal reservation')
            try:
                op = next(job.steps)
            except StopIteration as done:
                job.result = done.value
                self.active ^= bit
                op = 'finish'
            prices[op] += 1

        if self.short_window:
            eighth = t & -t
            if (t//eighth) % 8 == 3 and t >= 11*eighth:
                width = 8*eighth
                self._complete(Span(t-11*eighth, width.bit_length()-1))
        span = promotion(t, t)
        announced = b''
        if span is not None:
            if not self.short_window or span.width < 8:
                self._complete(span)
            self.ready[span] = self.prepared.pop(span)
            announced = self.ready[span].root.head.digest
        label = node.head.lo[0]
        rank = self.counts[label]
        self.counts[label] += 1
        self.ready[Span(last, 0)] = Cell(node, [(rank, node)])
        head = self._register(t, node, announced)
        self.time = t
        prices['quota'] = quota
        return head, prices

    def head(self, t):
        require(0 <= t <= self.time, 'head outside currently published history')
        return self.archive.heads[t].hashed if t else NIL

    def open(self, t, key, lo, hi, *, latest=False):
        spans = covered(t)
        events = []
        roots = []
        for span in spans:
            end = span.start+span.width
            tick = end+span.width//2
            entry = self.archive.entries[tick-1]
            path = self.archive.prove(t, tick-1)
            events.append([entry.singleton, entry.promotion, list(path.lists), list(path.trees)])
            roots.append(self.ready[span].root)
        return encode([events, query_packet(roots, key, lo, hi, latest=latest)])


def sum_work(prices):
    return sum(prices[k] for k in ('scan', 'place', 'pure', 'upper', 'finish'))


def receive(pinned, t, key, lo, hi, packet, *, latest=False):
    require(type(t) is int and 0 <= t < 1 << 64 and len(pinned) == 32, 'invalid pin')
    if t == 0:
        require(pinned == NIL, 'wrong empty history')
    events, proof = decode(packet)
    spans = covered(t)
    require(len(events) == len(spans), 'missing or extra ready catalogue')
    roots = []
    for span, (single, promoted, lists, trees) in zip(spans, events, strict=True):
        tick = span.start+span.width+span.width//2
        entry = Announcement(tick-1, single, promoted)
        require(verify_position(pinned, t, tick-1, entry, PositionProof(lists, trees)),
                'announcement was not included in the stipulated historical head')
        require(bool(promoted) == bool(promotion(tick, tick)), 'incorrect scheduled promotion field')
        roots.append(promoted if span.height else single)
    return verify_query(roots, key, lo, hi, proof, latest=latest)
