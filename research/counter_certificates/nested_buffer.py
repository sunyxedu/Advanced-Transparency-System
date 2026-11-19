"""Authenticate one small whole-node buffer and coalesce exact-key histories inside it."""

from dataclasses import dataclass
from copy import copy
from functools import lru_cache
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash, visit
from nested_postings import Group, Ref, append_ref
from packed_digit_runs import require
from rfc_belt_view import BeltDirectory
from rfc_typed_belt import Stream, TypedBelt, commitment, original_root, verify_increment


def step_shape(increment):
    return (tuple((p.count, p.perfect) for p in increment.prior),
            increment.old_program, increment.new_program)


@lru_cache
def local_shapes(capacity):
    belt = TypedBelt(Stream.PAYLOAD)
    return tuple(step_shape(belt.append_leaf(sha256(pack(">Q", i)).digest())) for i in range(capacity))


class Layout:
    def __init__(self, width, capacity, tag_bits, multiplier):
        require(2 <= width < 1 << 16 and 2 <= capacity and tag_bits > 0
                and capacity*(tag_bits+1) <= width and capacity*(capacity-1).bit_length() <= width
                and 0 < multiplier < 1 << width and multiplier % 2 == 1, "bad packed buffer dimensions")
        self.width, self.capacity, self.bits, self.a = width, capacity, tag_bits, multiplier
        self.word = (1 << width)-1
        self.rank_bits = (capacity-1).bit_length()
        self.rank_mask = (1 << self.rank_bits)-1
        ones = [0]
        for _ in range(capacity):
            ones.append((ones[-1] << (tag_bits+1)) | 1)
        self.ones = tuple(ones)
        self.shapes = local_shapes(capacity)

    def tag(self, key):
        require(type(key) is int and 0 <= key <= self.word, "key exceeds route width")
        return ((key*self.a) & self.word) >> (self.width-self.bits)

    def salted(self, multiplier):
        require(type(multiplier) is int and 0 < multiplier <= self.word and multiplier & 1,
                "invalid word multiplier")
        result = copy(self)
        result.a = multiplier
        return result

    def equal_bits(self, tags, lanes, tag):
        ones = self.ones[lanes]
        guards = ones << self.bits
        difference = tags ^ (ones*tag)
        return guards & ~((difference | guards)-ones)

    def slots(self, header, key):
        stride = self.bits+1
        equal = self.equal_bits(header.tags, header.lanes, self.tag(key))
        while equal:
            bit = equal & -equal
            yield (bit.bit_length()-1)//stride
            equal ^= bit

    def rank(self, header, slot):
        return (header.ranks >> (slot*self.rank_bits)) & self.rank_mask


@dataclass(frozen=True, slots=True)
class Header:
    count: int
    lanes: int
    tags: int
    ranks: int
    tape: bytes


EMPTY = Header(0, 0, 0, 0, commitment(Stream.PAYLOAD, None))


@dataclass(frozen=True, slots=True)
class Entry:
    key: int
    inputs: int
    ref: Ref

    def leaf(self):
        require(type(self.key) is int and self.key >= 0 and self.key.bit_length() < 1 << 16 and type(self.inputs) is int
                and 1 <= self.inputs <= self.ref.count and self.inputs < 1 << 64, "bad buffered head")
        if self.key.bit_length()<=256:
            key=b"NPHEAD01"+self.key.to_bytes(32,"big")
        else:
            size=(self.key.bit_length()+7)//8
            key=b"NPHEAD02"+pack(">H",size)+self.key.to_bytes(size,"big")
        return sha256(key+pack(">Q",self.inputs)+self.ref.encode()).digest()


@dataclass(frozen=True, slots=True)
class Positions:
    bridge: object
    rows: tuple
    siblings: tuple


def opened_ranks(count, ranks):
    require(all(type(i) is int and 0 <= i < count for i in ranks) and len(set(ranks)) == len(ranks),
            "invalid packed positions")
    return list(range(count)) if len(ranks)*count.bit_length() >= count else sorted(ranks)


def positions(header, ranks, proof):
    if not ranks:
        require(proof is None, "unexpected empty position proof")
        return {}
    require(type(proof) is Positions and type(proof.rows) is tuple and type(proof.siblings) is tuple,
            "missing packed positions")
    opened = opened_ranks(header.count, ranks)
    require(len(proof.rows) == len(opened) and all(type(row) is Entry for row in proof.rows),
            "wrong positional head count")
    entries = dict(zip(opened, proof.rows, strict=True))
    other = iter(proof.siblings)
    def outside(_start, _size):
        node = next(other, None)
        require(type(node) is bytes and len(node) == 32, "missing positional sibling")
        return node
    root = visit(header.count, [(i, i+1) for i in opened], outside,
                 lambda i: entries[i].leaf(), TreeHash.join)
    stop = object()
    require(next(other, stop) is stop and root == original_root(Stream.PAYLOAD, header.count, header.tape,
            proof.bridge), "invalid buffer tape opening")
    return {rank: entries[rank] for rank in ranks}


def find(layout, header, key, proof):
    slots = list(layout.slots(header, key))
    ranks = [layout.rank(header, slot) for slot in slots]
    entries = positions(header, ranks, proof)
    hits = [(slot, entries[rank]) for slot, rank in zip(slots, ranks, strict=True) if entries[rank].key == key]
    require(len(hits) <= 1, "duplicate full-key lane")
    return hits[0] if hits else (header.lanes, None)


@dataclass(frozen=True, slots=True)
class Update:
    candidates: Positions | None
    peaks: tuple
    increment: object


def append(layout, header, key, child, proof):
    require(type(header) is Header and 0 <= header.lanes <= header.count < layout.capacity
            and type(proof) is Update, "invalid local admission")
    slot, prior = find(layout, header, key, proof.candidates)
    return append_at(layout, header, key, child, proof, slot, prior)


def append_at(layout, header, key, child, proof, slot, prior):
    require(type(proof) is Update and 0 <= header.lanes <= header.count < layout.capacity
            and 0 <= slot <= header.lanes and (slot == header.lanes) == (prior is None),
            "invalid checked slot")
    inputs, old = (0, None) if prior is None else (prior.inputs, prior.ref)
    new = Entry(key, inputs+1, append_ref(inputs, old, proof.peaks, child))
    tape = verify_increment(Stream.PAYLOAD, header.count, header.tape, new.leaf(), proof.increment)
    require(step_shape(proof.increment) == layout.shapes[header.count], "incorrect local tape topology")
    tags = header.tags
    if prior is None:
        tags |= layout.tag(key) << (slot*(layout.bits+1))
    shift = slot*layout.rank_bits
    ranks = (header.ranks & ~(layout.rank_mask << shift)) | (header.count << shift)
    return Header(header.count+1, header.lanes+int(prior is None), tags, ranks, tape)


def flush(layout, header, proof):
    require(header.count == layout.capacity, "premature whole-buffer flush")
    ranks = [layout.rank(header, slot) for slot in range(header.lanes)]
    entries = positions(header, ranks, proof)
    return tuple(entries[i] for i in ranks)


class Archive:
    def __init__(self, layout):
        self.layout, self.state = layout, EMPTY
        self.rows, self.groups = [], {}
        self.belt = TypedBelt(Stream.PAYLOAD)
        self.tree = BeltDirectory(self.belt)

    def proof(self, ranks):
        if not ranks:
            return None
        opened = opened_ranks(len(self.rows), ranks)
        cut = self.tree.at(len(self.rows))
        siblings = []
        visit(len(self.rows), [(i, i+1) for i in opened],
              lambda s, k: siblings.append(cut.subroot(s, k)), lambda _i: None, lambda *_: None)
        return Positions(self.belt.bridge(), tuple(self.rows[i] for i in opened), tuple(siblings))

    def lookup(self, key):
        ranks = [self.layout.rank(self.state, slot) for slot in self.layout.slots(self.state, key)]
        return self.proof(ranks)

    def record(self, key, child, candidates):
        group = self.groups.setdefault(key, Group())
        peaks = group.append(child)
        entry = Entry(key, group.inputs, group.root().ref)
        proof = Update(candidates, peaks, self.belt.append_leaf(entry.leaf()))
        self.rows.append(entry)
        return proof

    def add(self, key, child):
        proof = self.record(key, child, self.lookup(key))
        self.state = append(self.layout, self.state, key, child.ref, proof)
        return proof

    def discharge(self):
        ranks = [self.layout.rank(self.state, slot) for slot in range(self.state.lanes)]
        proof = self.proof(ranks)
        heads = flush(self.layout, self.state, proof)
        payloads = tuple((e.key, self.groups[e.key].root()) for e in heads)
        require(all(e.ref == n.ref for e, (_, n) in zip(heads, payloads, strict=True)), "flush root mismatch")
        return payloads, proof
