"""Historical rank openings over a broadcast FIFO's chronological residual.

The fixed-width diagnostic reuses the physical-slot index of the existing
dynamic fusion node. The externally pinned header must have been replayed
from its source. The directory digest is opaque to this local primitive.
"""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

from check_dynamic_fusion_node import Node, NodeProfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def word(value):
    require(type(value) is int and 0 <= value < 1 << 64, 'unsigned word')
    return value.to_bytes(8, 'big')


def digest_bytes(value):
    require(type(value) is bytes and len(value) == 32, 'digest width')
    return value


@dataclass(frozen=True)
class Header:
    owner: int
    generation: int
    watermark: int
    count: int
    order: int
    forest: bytes
    tail: bytes
    directory: bytes


class Profile:
    def __init__(self, capacity, pack):
        require(type(capacity) is int and 2 <= capacity <= 16, 'fixture capacity')
        require(type(pack) is int and 1 <= pack <= capacity, 'chunk capacity')
        self.capacity, self.pack = capacity, pack
        arity = max(4, 1 << (capacity - 1).bit_length())
        self.fusion = NodeProfile.make(arity**4, arity)
        self.lane = self.fusion.slot_bits
        self.order_bytes = (capacity*self.lane + 7)//8
        self.domain = b'ats/ordered-fifo/v1\0' + word(capacity) + word(pack)
        self.nil = self.hash(b'N')

    def hash(self, tag, *fields):
        return sha256(self.domain + tag + b''.join(fields)).digest()

    def at(self, header, rank):
        offset = (header.order >> (self.lane*rank)) & ((1 << self.lane) - 1)
        require(offset < header.count, 'rank offset')
        return offset

    def header_hash(self, header):
        require(type(header) is Header and type(header.count) is int
                and 0 <= header.count < self.capacity, 'residual length')
        require(type(header.order) is int and header.order >= 0
                and header.order.bit_length() <= self.lane*header.count, 'packed ranks')
        return self.hash(b'H', word(header.owner), word(header.generation), word(header.watermark),
                         word(header.count), header.order.to_bytes(self.order_bytes, 'big'),
                         digest_bytes(header.forest), digest_bytes(header.tail),
                         digest_bytes(header.directory))

    def chunk_hash(self, owner, generation, index, pairs):
        size = len(pairs)
        require(0 < size <= self.pack, 'chunk length')
        fields = b''.join(word(slot) + word(row) for slot, row in pairs)
        return self.hash(b'C', word(owner), word(generation), word(index), word(size), fields)


def peaks_for(chunks):
    """Aligned perfect subtrees from left to right, determined by the length."""
    start = 0
    while chunks:
        width = 1 << (chunks.bit_length() - 1)
        yield start, width
        start += width
        chunks -= width


def peak_for(geometry, index):
    for position, (start, width) in enumerate(geometry):
        if start <= index < start + width:
            return position, start, width
    raise ValueError('full-chunk coordinate')


@dataclass(frozen=True)
class Opening:
    pairs: tuple
    siblings: tuple


@dataclass(frozen=True)
class Proof:
    header: Header
    rank: int
    peaks: tuple
    openings: tuple


def neighbors(rank, count):
    return range(max(0, rank - 1), min(count, rank + 1))


class Archive:
    def __init__(self, profile):
        self.p = profile
        self.headers, self.folds, self.branches, self.chunks = {}, {}, {}, {}
        self.full_at = {}

    def chunk_at(self, header, index):
        if index == header.count//self.p.pack:
            return self.chunks[header.tail][3]
        return self.chunks[self.full_at[header.owner, header.generation, index]][3]

    def prove(self, root, key, work=None):
        word(key)
        h = self.headers[root]
        p = self.p
        lo, hi = 0, h.count
        while lo < hi:
            mid = (lo + hi)//2
            index, lane = divmod(p.at(h, mid), p.pack)
            slot = self.chunk_at(h, index)[lane][0]
            if work is not None:
                work['direct_slot_probes'] += 1
            if slot <= key:
                lo = mid + 1
            else:
                hi = mid
        return self.open_boundary(root, lo)

    def open_boundary(self, root, rank):
        p, h = self.p, self.headers[root]
        require(type(rank) is int and 0 <= rank <= h.count, 'boundary rank')
        indices = [p.at(h, r)//p.pack for r in neighbors(rank, h.count)]
        full = h.count//p.pack
        geometry = tuple(peaks_for(full))
        peaks = []
        if any(index < full for index in indices):
            head = h.forest
            while head != p.nil:
                head, peak = self.folds[head]
                peaks.append(peak)
            peaks.reverse()
            require(len(peaks) == len(geometry), 'archived forest')
        openings = []
        for index in indices:
            path = []
            if index < full:
                pos, start, width = peak_for(geometry, index)
                node = peaks[pos]
                while width > 1:
                    width //= 2
                    left, right = self.branches[node]
                    if index < start + width:
                        node = left
                        path.append(right)
                    else:
                        node = right
                        path.append(left)
                        start += width
                path.reverse()
            openings.append(Opening(self.chunk_at(h, index), tuple(path)))
        return Proof(h, rank, tuple(peaks), tuple(openings))

    def retain(self, roots):
        """Copy just the typed reachable graph and rebuild its weak coordinates."""
        live = Archive(self.p)
        todo = [('headers', root) for root in roots]
        while todo:
            kind, digest = todo.pop()
            dest = getattr(live, kind)
            if digest == self.p.nil or digest in dest:
                continue
            obj = getattr(self, kind)[digest]
            dest[digest] = obj
            if kind == 'headers':
                todo.extend((('folds', obj.forest), ('chunks', obj.tail)))
            elif kind == 'folds':
                previous, peak = obj
                todo.extend((('folds', previous),
                             ('branches' if peak in self.branches else 'chunks', peak)))
            elif kind == 'branches':
                todo.extend(('branches' if child in self.branches else 'chunks', child)
                            for child in obj)
            elif len(obj[3]) == self.p.pack:
                live.full_at[obj[:3]] = digest
        return live


class Buffer:
    def __init__(self, archive, owner):
        word(owner)
        self.archive, self.owner, self.p = archive, owner, archive.p
        self.generation = self.watermark = 0
        self.work = Counter()
        self._reset()

    def _reset(self):
        self.control = Node(self.p.fusion)
        self.pending, self.peaks = [], []
        self.full = 0
        self.tail = self.p.nil

    def _store_chunk(self, pairs):
        coords = self.owner, self.generation, self.full
        digest = self.p.chunk_hash(*coords, pairs)
        self.archive.chunks[digest] = (*coords, pairs)
        if len(pairs) == self.p.pack:
            self.archive.full_at[coords] = digest
        return digest

    def _seal(self, pairs):
        peak = self._store_chunk(pairs)
        width = 1
        while self.peaks and self.peaks[-1][0] == width:
            _, left, _ = self.peaks.pop()
            parent = self.p.hash(b'I', left, peak)
            self.archive.branches[parent] = left, peak
            width *= 2
            peak = parent
            self.work['inner_hashes'] += 1
        before = self.peaks[-1][2] if self.peaks else self.p.nil
        folded = self.p.hash(b'F', before, peak)
        self.archive.folds[folded] = before, peak
        self.peaks.append((width, peak, folded))
        self.full += 1
        self.work['sealed_chunks'] += 1
        self.work['fold_hashes'] += 1

    def receive(self, pairs):
        """Release the oldest capacity arrivals and install the surviving suffix."""
        require(0 < len(pairs) <= self.p.capacity, 'receive size')
        watermark = self.watermark
        for slot, row in pairs:
            word(slot)
            word(row)
            require(watermark <= row < (1 << 64) - 1, 'chronological receipt')
            watermark = row + 1
        self.watermark = watermark
        released = ()
        needed = self.p.capacity - len(self.pending)
        if len(pairs) >= needed:
            released = tuple(self.pending) + tuple(pairs[:needed])
            pairs = pairs[needed:]
            self.generation += 1
            self._reset()
            self.work['flushes'] += 1
        for slot, row in pairs:
            offset = len(self.pending)
            if not self.control.insert((slot << self.p.lane) | offset, offset):
                raise AssertionError('duplicate chronological offset')
            self.pending.append((slot, row))
            if len(self.pending) % self.p.pack == 0:
                self._seal(tuple(self.pending[-self.p.pack:]))
        partial = len(self.pending) % self.p.pack
        self.tail = self._store_chunk(tuple(self.pending[-partial:])) if partial else self.p.nil
        self.work['tail_hashes'] += int(bool(partial))
        self.work['receives'] += 1
        return released

    def publish(self, directory):
        forest = self.peaks[-1][2] if self.peaks else self.p.nil
        header = Header(self.owner, self.generation, self.watermark, len(self.pending),
                        self.control.index, forest, self.tail, directory)
        root = self.p.header_hash(header)
        self.archive.headers[root] = header
        self.work['header_hashes'] += 1
        return root


def verify(p, root, key, proof):
    """Return the latest pending row or None. The source certifies sortedness."""
    word(key)
    h, rank = proof.header, proof.rank
    require(p.header_hash(h) == root, 'snapshot')
    require(type(rank) is int and 0 <= rank <= h.count, 'query rank')
    ranks = neighbors(rank, h.count)
    require(len(proof.openings) == len(ranks), 'neighbor count')
    full, partial = divmod(h.count, p.pack)
    require((h.forest == p.nil) == (full == 0) and (h.tail == p.nil) == (partial == 0),
            'empty references')
    geometry = tuple(peaks_for(full))
    offsets = [p.at(h, r) for r in ranks]
    need_peaks = any(offset//p.pack < full for offset in offsets)
    require(len(proof.peaks) == (len(geometry) if need_peaks else 0), 'peak count')
    if need_peaks:
        folded = p.nil
        for peak in proof.peaks:
            folded = p.hash(b'F', folded, digest_bytes(peak))
        require(folded == h.forest, 'peak list')
    result = None
    for r, offset, opening in zip(ranks, offsets, proof.openings):
        index, lane = divmod(offset, p.pack)
        require(len(opening.pairs) == (partial if index == full else p.pack), 'field count')
        digest = p.chunk_hash(h.owner, h.generation, index, opening.pairs)
        if index == full:
            require(not opening.siblings and digest == h.tail, 'partial tail')
        else:
            pos, start, width = peak_for(geometry, index)
            require(len(opening.siblings) == width.bit_length() - 1, 'chunk path length')
            relative = index - start
            for sibling in opening.siblings:
                sibling = digest_bytes(sibling)
                digest = (p.hash(b'I', sibling, digest) if relative & 1
                          else p.hash(b'I', digest, sibling))
                relative //= 2
            require(digest == proof.peaks[pos], 'chunk path')
        slot, row = opening.pairs[lane]
        require(row < h.watermark, 'row watermark')
        if r < rank:
            require(slot <= key, 'left neighbor')
            if slot == key:
                result = row
        else:
            require(slot > key, 'right neighbor')
    return result
