"""Sorted temporal slot maps under one source-checkpoint forest commitment.

Conventional merged maps, authenticated neighbors and a chronological forest.
This is a comparator adapter, not the BUD paper's wire protocol or a new AD.
Construction needs certified own-source semantics; sortedness is not proved
from arbitrary unaudited roots. Counts are exact diagnostics, not timings.
"""

from collections import Counter
from copy import copy
from dataclasses import dataclass
from hashlib import sha256
import heapq
import json
from weakref import WeakValueDictionary

from linear_belt import Store, verify_inclusion


def natural(x):
    return type(x) is int and x >= 0


def encoded(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()


def hashed(data, work):
    if work is not None:
        work['hash_calls'] += 1
        work['hash_input_bytes'] += len(data)
    return sha256(data).digest()


@dataclass(frozen=True)
class Profile:
    context: bytes
    base: int = 2
    bits: int = 16

    def __post_init__(self):
        assert type(self.context) is bytes and len(self.context) == 32
        assert type(self.base) is int and 2 <= self.base <= 16
        assert type(self.bits) is int and 8 <= self.bits <= 64

    @property
    def limit(self):
        return (1 << self.bits)-1

    @property
    def prefix(self):
        return b'ats/temporal-slot-forest/v1\0'+self.context+bytes((self.base, self.bits))

    def pair(self, pair):
        assert type(pair) is tuple and len(pair) == 2
        assert all(natural(x) and x < self.limit for x in pair)
        return b''.join(x.to_bytes((self.bits+7)//8, 'big') for x in pair)

    def commitment(self, descriptors, work=None):
        return hashed(self.prefix+b'F'+encoded([d.fields() for d in descriptors]), work)


@dataclass(frozen=True)
class Descriptor:
    start: int
    stop: int
    begin: int
    end: int
    size: int
    root: bytes

    def fields(self):
        return [self.start, self.stop, self.begin, self.end, self.size, self.root.hex()]


class Domains:
    def __init__(self, profile, descriptor, work=None):
        self.prefix = profile.prefix+b'M'+encoded(
            [descriptor.start, descriptor.stop, descriptor.begin, descriptor.end])+b'\0'
        self.work = work
        self.empty = hashed(self.prefix+b'E', work)

    def leaf(self, body):
        return hashed(self.prefix+b'L'+body, self.work)

    def join(self, left, right):
        assert all(type(x) is bytes and len(x) == 32 for x in (left, right))
        return hashed(self.prefix+b'N'+left+right, self.work)


@dataclass(frozen=True)
class Opening:
    index: int
    pair: tuple
    siblings: tuple


@dataclass(frozen=True)
class MapProof:
    openings: tuple


class Run:
    def __init__(self, profile, start, stop, begin, end, pairs, work):
        assert type(pairs) is tuple and all(type(pair) is tuple for pair in pairs)
        assert 0 <= begin <= end <= profile.limit and len(pairs) <= end-begin
        assert all(a[0] < b[0] for a, b in zip(pairs, pairs[1:]))
        self.p, self.pairs = profile, pairs
        empty = Descriptor(start, stop, begin, end, len(pairs), b'\0'*32)
        self.store = Store(Domains(profile, empty, work), profile.limit)
        for pair in pairs:
            assert begin <= pair[1] < end
            self.store.append(profile.pair(pair))
        self.descriptor = Descriptor(start, stop, begin, end, len(pairs), self.store.root())
        work['created_maps'] += 1
        work['created_map_entries'] += len(pairs)
        work['created_map_hash_cells'] += len(self.store.manager.archive)
        # These are static maps. Old proof generation retains their complete
        # charged hash archive but does not need current frontier controls.
        self.store.manager.peaks = self.store.manager.regions = self.store.manager.pairs = None
        self.store.domains.work = None

    def prove(self, slot, work=None):
        lo, hi = 0, len(self.pairs)
        while lo < hi:
            middle = (lo+hi)//2
            if work is not None:
                work['map_search_comparisons'] += 1
            if self.pairs[middle][0] < slot:
                lo = middle+1
            else:
                hi = middle
        positions = ([lo] if lo < len(self.pairs) and self.pairs[lo][0] == slot
                     else [i for i in (lo-1, lo) if 0 <= i < len(self.pairs)])
        view = copy(self.store)
        view.domains = Domains(self.p, self.descriptor, work)
        return MapProof(tuple(Opening(i, self.pairs[i], tuple(view.inclusion(i, len(self.pairs))))
                              for i in positions))


def descriptor_checked(p, d):
    assert type(d) is Descriptor and all(natural(x) for x in
        (d.start, d.stop, d.begin, d.end, d.size))
    assert d.start < d.stop <= p.limit and d.begin <= d.end <= p.limit
    assert d.size <= d.end-d.begin and type(d.root) is bytes and len(d.root) == 32


def map_read(p, d, slot, proof, work=None):
    descriptor_checked(p, d)
    assert natural(slot) and slot < p.limit
    assert type(proof) is MapProof and type(proof.openings) is tuple and len(proof.openings) <= 2
    domains = Domains(p, d, work)
    if d.size == 0:
        assert not proof.openings and d.root == domains.empty
        return None
    assert proof.openings
    for opening in proof.openings:
        assert type(opening) is Opening and natural(opening.index) and opening.index < d.size
        body = p.pair(opening.pair)
        assert d.begin <= opening.pair[1] < d.end
        assert type(opening.siblings) is tuple and len(opening.siblings) <= 2*d.size.bit_length()+3
        assert all(type(x) is bytes and len(x) == 32 for x in opening.siblings)
        verify_inclusion(domains, body, opening.index, d.size, d.root, opening.siblings)
        if work is not None:
            work['opened_map_entries'] += 1
            work['map_path_hashes'] += len(opening.siblings)
    if len(proof.openings) == 1:
        opening, = proof.openings
        key, ordinal = opening.pair
        if key == slot:
            return ordinal
        assert opening.index == 0 and slot < key or opening.index == d.size-1 and key < slot
    else:
        left, right = proof.openings
        assert left.index+1 == right.index and left.pair[0] < slot < right.pair[0]
    return None


class HeapEntry:
    def __init__(self, slot, ordinal, run, position, work):
        self.slot, self.ordinal, self.run, self.position, self.work = slot, ordinal, run, position, work

    def __lt__(self, other):
        self.work['merge_comparisons'] += 1
        return (self.slot, self.run) < (other.slot, other.run)


def merge(runs, work):
    heap, result = [], []
    for i, run in enumerate(runs):
        if run.pairs:
            slot, ordinal = run.pairs[0]
            heapq.heappush(heap, HeapEntry(slot, ordinal, i, 0, work))
    while heap:
        value = heapq.heappop(heap)
        work['merged_input_entries'] += 1
        if result and result[-1][0] == value.slot:
            result[-1] = value.slot, max(value.ordinal, result[-1][1])
        else:
            result.append((value.slot, value.ordinal))
        position = value.position+1
        if position < len(runs[value.run].pairs):
            slot, ordinal = runs[value.run].pairs[position]
            heapq.heappush(heap, HeapEntry(slot, ordinal, value.run, position, work))
    work['merged_output_entries'] += len(result)
    return tuple(result)


@dataclass(frozen=True)
class Pin:
    epochs: int
    rows: int
    slots: int
    root: bytes


@dataclass(frozen=True)
class Snapshot:
    pin: Pin
    runs: tuple


@dataclass(frozen=True)
class Read:
    frontier: tuple
    maps: tuple


class Forest:
    def __init__(self, profile):
        self.p, self.work, self.maps = profile, Counter(), WeakValueDictionary()
        self.frontier, self.epochs, self.rows, self.slots = [], 0, 0, 0
        self.pin = Pin(0, 0, 0, profile.commitment(()))
        self.closed = False

    def create(self, start, stop, begin, end, pairs):
        run = Run(self.p, start, stop, begin, end, pairs, self.work)
        self.maps[id(run)] = run
        return run

    def publish(self, pairs, rows, slots):
        assert not self.closed and type(pairs) is tuple
        assert natural(rows) and self.rows <= rows <= self.p.limit
        assert natural(slots) and self.slots <= slots <= rows and self.epochs+1 <= self.p.limit
        assert len(pairs) <= rows-self.rows
        assert all(type(pair) is tuple and len(pair) == 2 for pair in pairs)
        assert all(natural(r) and self.rows <= r < rows and natural(s) and s < slots for s, r in pairs)
        assert all(a[0] < b[0] for a, b in zip(pairs, pairs[1:]))
        assert {s for s, _ in pairs if s >= self.slots} == set(range(self.slots, slots))
        try:
            frontier = self.frontier[:]
            self.work['frontier_control_copies'] += len(frontier)
            frontier.append(self.create(self.epochs, self.epochs+1, self.rows, rows, pairs))
            a = self.p.base
            while len(frontier) >= a:
                group = frontier[-a:]
                widths = [x.descriptor.stop-x.descriptor.start for x in group]
                if len(set(widths)) != 1:
                    break
                assert all(x.descriptor.stop == y.descriptor.start and
                           x.descriptor.end == y.descriptor.begin for x, y in zip(group, group[1:]))
                united = merge(group, self.work)
                newer = self.create(group[0].descriptor.start, group[-1].descriptor.stop,
                                    group[0].descriptor.begin, group[-1].descriptor.end, united)
                del frontier[-a:]
                frontier.append(newer)
            descriptors = tuple(run.descriptor for run in frontier)
            self.work['publication_descriptor_copies'] += len(descriptors)
            self.pin = Pin(self.epochs+1, rows, slots, self.p.commitment(descriptors, self.work))
            self.frontier, self.epochs, self.rows, self.slots = frontier, self.epochs+1, rows, slots
            self.work['base_map_entries'] += len(pairs)
            return Snapshot(self.pin, tuple(frontier))
        except Exception:
            self.closed = True
            raise

    def detach(self):
        self.frontier, self.closed = [], True


def prove(snapshot, slot, work=None):
    assert type(snapshot) is Snapshot and natural(slot) and slot < snapshot.pin.slots
    opened = []
    for run in reversed(snapshot.runs):
        proof = run.prove(slot, work)
        opened.append(proof)
        if len(proof.openings) == 1 and proof.openings[0].pair[0] == slot:
            return Read(tuple(run.descriptor for run in snapshot.runs), tuple(opened))
    raise AssertionError('allocated slot has no first logged assignment')


def read(p, pin, slot, proof, work=None):
    assert type(pin) is Pin and all(natural(x) for x in (pin.epochs, pin.rows, pin.slots))
    assert 0 < pin.epochs <= p.limit and 0 < pin.slots <= pin.rows <= p.limit
    assert natural(slot) and slot < pin.slots
    assert type(proof) is Read and type(proof.frontier) is tuple and type(proof.maps) is tuple
    assert type(pin.root) is bytes and len(pin.root) == 32
    levels, value = 0, pin.epochs
    while value:
        levels, value = levels+1, value//p.base
    assert 0 < len(proof.frontier) <= (p.base-1)*levels
    assert 0 < len(proof.maps) <= len(proof.frontier)
    epoch, row, prior_width, sizes = 0, 0, pin.epochs+1, Counter()
    for descriptor in proof.frontier:
        descriptor_checked(p, descriptor)
        assert (descriptor.start, descriptor.begin) == (epoch, row)
        width, power = descriptor.stop-descriptor.start, 1
        while power < width:
            power *= p.base
        assert power == width and descriptor.start % width == 0 and width <= prior_width
        sizes[width] += 1
        assert sizes[width] < p.base
        epoch, row, prior_width = descriptor.stop, descriptor.end, width
    assert (epoch, row) == (pin.epochs, pin.rows)
    assert p.commitment(proof.frontier, work) == pin.root
    if work is not None:
        work['frontier_descriptors'] += len(proof.frontier)
    for i, (descriptor, opening) in enumerate(zip(reversed(proof.frontier), proof.maps)):
        value = map_read(p, descriptor, slot, opening, work)
        if work is not None:
            work['opened_maps'] += 1
        if value is not None:
            assert i+1 == len(proof.maps)
            return value
    raise AssertionError('missing inclusion or later exclusion')
