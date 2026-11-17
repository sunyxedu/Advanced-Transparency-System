"""One-child chronological routing with authenticated old pending occurrences."""

from collections import Counter, deque
from dataclasses import dataclass

from check_dynamic_fusion_node import Controls
from fusion_microtree import floor_rank
import ordered_fifo_generation as ordered


@dataclass(frozen=True)
class Routing:
    lo: int
    shift: int
    degree: int
    active: int
    children: bytes

    def commitment(self, profile):
        return profile.hash(b'A', ordered.word(self.lo), ordered.word(self.shift), ordered.word(self.degree),
                            ordered.word(self.active), ordered.digest_bytes(self.children))


@dataclass(frozen=True)
class Snapshot:
    root: bytes
    routing: Routing
    controls: tuple


@dataclass(frozen=True)
class Proof:
    routing: Routing
    boundary: ordered.Proof


class Archive(ordered.Archive):
    def chunk_at(self, header, index):
        """Seek an old chronological position solely through its committed DAG."""
        full = header.count // self.p.pack
        if index == full:
            return self.chunks[header.tail][3]
        head = header.forest
        for start, width in reversed(tuple(ordered.peaks_for(full))):
            head, tree = self.folds[head]
            if start <= index < start + width:
                while width > 1:
                    width //= 2
                    left, right = self.branches[tree]
                    if index < start + width:
                        tree = left
                    else:
                        start += width
                        tree = right
                return self.chunks[tree][3]
        raise ValueError('archived field outside the full prefix')

    def retain_roots(self, roots):
        kept = super().retain(roots)
        result = Archive(self.p)
        result.headers, result.chunks = kept.headers, kept.chunks
        result.folds, result.branches = kept.folds, kept.branches
        return result

    def open(self, snapshot, slot):
        p, header = self.p, self.headers[snapshot.root]
        control = Controls.from_words(p.fusion, snapshot.controls)
        ordered.require((control.count, control.index) == (header.count, header.order), 'rank advice')

        def read_key(offset):
            index, lane = divmod(offset, p.pack)
            key = self.chunk_at(header, index)[lane][0]
            return (key << p.lane) | offset

        ordered.word(slot)
        largest = (slot << p.lane) | ((1 << p.lane)-1)
        rank = floor_rank(control, largest, read_key) + 1
        return Proof(snapshot.routing, self.open_boundary(snapshot.root, rank))


class Chronology(ordered.Buffer):
    def _store_chunk(self, pairs):
        # No secondary leaf-coordinate index is maintained. Each scheduled
        # full-key probe uses a bounded number of logarithmic DAG seeks.
        coords = self.owner, self.generation, self.full
        digest = self.p.chunk_hash(*coords, pairs)
        self.archive.chunks[digest] = (*coords, pairs)
        return digest

    def compact(self, survivors):
        watermark = self.watermark
        self.generation += 1
        self._reset()
        self.watermark = 0
        if survivors and self.receive(survivors):
            raise AssertionError('compacted residual exceeds its physical generation')
        self.watermark = watermark


class Buffer:
    def __init__(self, archive, owner, lo, shift, degree):
        p = archive.p
        ordered.require(degree >= 2 and degree & (degree-1) == 0 and
                        p.capacity == 2*degree*p.pack, 'lane profile')
        ordered.require(0 <= shift < 64 and lo >= 0 and lo % (degree << shift) == 0, 'interval')
        self.p, self.lo, self.shift, self.degree = p, lo, shift, degree
        self.core = Chronology(archive, owner)
        self.threshold = degree*p.pack
        self.work = Counter()
        self._clear_lanes()

    def _clear_lanes(self):
        self.lanes = [deque() for _ in range(self.degree)]
        self.active = self.ready = self.count = 0

    def _track(self, offset, slot):
        digit = (slot - self.lo) >> self.shift
        self.lanes[digit].append(offset)
        self.active |= 1 << offset
        if len(self.lanes[digit]) == self.p.pack:
            self.ready |= 1 << digit
        self.count += 1

    def receive(self, pairs):
        ordered.require(0 < len(pairs) <= self.p.pack, 'incoming packet')
        watermark = self.core.watermark
        for slot, row in pairs:
            ordered.word(slot)
            ordered.word(row)
            ordered.require(self.lo <= slot < self.lo + (self.degree << self.shift) and
                            watermark <= row < (1 << 64)-1, 'lane receipt')
            watermark = row + 1

        if len(self.core.pending) + len(pairs) >= self.p.capacity:
            survivors = [pair for i, pair in enumerate(self.core.pending) if self.active & (1 << i)]
            self.work['scanned_positions'] += len(self.core.pending)
            self.work['copied_survivors'] += len(survivors)
            self.work['compactions'] += 1
            self.core.compact(survivors)
            self._clear_lanes()
            for offset, (slot, _) in enumerate(survivors):
                self._track(offset, slot)
        first = len(self.core.pending)
        if self.core.receive(pairs):
            raise AssertionError('incoming packet exceeds the compacted generation')
        for offset, (slot, _) in enumerate(pairs, first):
            self._track(offset, slot)
        self.work['arrivals'] += len(pairs)
        if self.count < self.threshold:
            return None
        assert self.ready
        digit = (self.ready & -self.ready).bit_length()-1
        lane, released = self.lanes[digit], []
        for _ in range(self.p.pack):
            offset = lane.popleft()
            self.active &= ~(1 << offset)
            released.append(self.core.pending[offset])
        if len(lane) < self.p.pack:
            self.ready &= ~(1 << digit)
        self.count -= self.p.pack
        self.work['forwarded'] += self.p.pack
        return digit, tuple(released)

    def capture(self, child_root):
        routing = Routing(self.lo, self.shift, self.degree, self.active, child_root)
        root = self.core.publish(routing.commitment(self.p))
        return Snapshot(root, routing, self.core.control.words())


def verify(p, root, slot, proof):
    ordered.word(slot)
    r, q = proof.routing, proof.boundary
    ordered.require(type(r.degree) is int and r.degree >= 2 and r.degree & (r.degree-1) == 0
                    and p.capacity == 2*r.degree*p.pack and type(r.shift) is int and 0 <= r.shift < 64,
                    'routing profile')
    span = r.degree << r.shift
    ordered.require(type(r.lo) is int and r.lo >= 0 and r.lo % span == 0 and r.lo <= slot < r.lo+span,
                    'query interval')
    ordered.require(type(r.active) is int and r.active >= 0 and r.active.bit_length() <= q.header.count,
                    'active positions')
    ordered.require(r.commitment(p) == q.header.directory, 'bound active mask and directory')
    row = ordered.verify(p, root, slot, q)
    if row is not None and r.active & (1 << p.at(q.header, q.rank-1)):
        return row
    return None
