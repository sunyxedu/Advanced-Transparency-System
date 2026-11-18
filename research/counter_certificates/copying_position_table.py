"""An authenticated mutable page backed by two bounded append-only Merkle Mountain Belts."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from hash_replay_batch import ABSENT, Event, checked_rows, digest
from packed_digit_runs import require
from peak_endpoints import mask_bytes
from rfc_typed_belt import Increment, Item, Stream, TypedBelt, commitment, joined, verify_increment


STREAM = Stream.PAYLOAD
VACANT = sha256(b"CPVACANT").digest()


def cell(slot, value):
    require(type(slot) is int and 0 <= slot < 1 << 32 and digest(value) and value != ABSENT,
            "invalid mutable slot")
    return sha256(b"CPCELL01" + pack(">I",slot) + value).digest()


def row_hash(left, right):
    return sha256(b"CPROW001" + left + right).digest()


@dataclass(frozen=True, slots=True)
class End:
    size: int
    root: bytes

    def encode(self):
        return pack(">I", self.size) + self.root


EMPTY = End(0, commitment(STREAM,None))


@dataclass(frozen=True, slots=True)
class Header:
    occupied: int
    old_slots: int
    tips: int
    remaining: int
    old: End
    active: End

    def encode(self):
        return (mask_bytes(self.occupied) + mask_bytes(self.old_slots) + mask_bytes(self.tips)
                + pack(">I",self.remaining) + self.old.encode() + self.active.encode())

    def seal(self):
        return sha256(b"CPSTATE1" + self.encode()).digest()

    def tip(self, arity, slot):
        return (self.tips >> (arity.bit_length()*slot)) & ((1 << arity.bit_length())-1)

    def check(self, arity):
        require(type(arity) is int and arity > 0 and arity.bit_count()==1 and
                type(self.occupied) is int and 0 <= self.occupied < 1 << arity and
                type(self.old_slots) is int and 0 <= self.old_slots and
                self.old_slots & ~self.occupied == 0 and type(self.tips) is int and
                0 <= self.tips < 1 << (arity.bit_length()*arity) and
                type(self.remaining) is int and 1 <= self.remaining <= max(1,self.occupied.bit_count())
                and self.old_slots.bit_count() <= self.remaining, "invalid copying table")
        for end in (self.old,self.active):
            require(type(end) is End and type(end.size) is int and 0 <= end.size <= arity
                    and digest(end.root) and (end.size or end == EMPTY), "invalid copying tape")
        require(self.active.size + self.remaining <= arity,"invalid epoch length")


def store_tip(arity, tips, slot, pointer):
    bits = arity.bit_length()
    require(0 <= pointer < 1 << bits,"local position exceeds packed digit")
    shift = bits*slot
    return (tips & ~(((1 << bits)-1) << shift)) | (pointer << shift)


def migration(header, slot):
    candidates = header.old_slots & ~(1 << slot)
    return (candidates & -candidates).bit_length()-1 if candidates else None


def advance(arity, header, slot, move, active):
    occupied = header.occupied | (1 << slot)
    old_slots = header.old_slots & ~(1 << slot)
    tips = store_tip(arity,header.tips,slot,2*header.active.size)
    if move is not None:
        tips = store_tip(arity,tips,move,2*header.active.size+1)
        old_slots &= ~(1 << move)
    if header.remaining == 1:
        require(not old_slots, "live slot still references a retiring generation")
        return Header(occupied,occupied,tips,occupied.bit_count(),active,EMPTY)
    return Header(occupied,old_slots,tips,header.remaining-1,header.old,active)


@dataclass(frozen=True, slots=True)
class Position:
    other: bytes
    path: tuple


def verify_point(arity, header, slot, value, proof):
    header.check(arity)
    require(type(slot) is int and 0 <= slot < arity and digest(value), "invalid copying query")
    if not header.occupied & (1 << slot):
        require(value == ABSENT and proof is None,"invalid vacant slot")
        return
    tip = header.tip(arity,slot)
    end = header.old if header.old_slots & (1 << slot) else header.active
    require(type(proof) is Position and digest(proof.other) and type(proof.path) is tuple
            and tip//2 < end.size, "missing specified mutable row")
    mine = cell(slot,value)
    leaf = row_hash(proof.other,mine) if tip & 1 else row_hash(mine,proof.other)
    item, index = Item(1,True,leaf), 0
    for left,sibling in proof.path:
        require(type(left) is bool and type(sibling) is Item,"invalid position sibling")
        sibling.encoding()
        if left:
            item = joined(STREAM,sibling,item)
            index += sibling.count
        else:
            item = joined(STREAM,item,sibling)
    require(index == tip//2 and item.count == end.size and commitment(STREAM,item) == end.root,
            "wrong copying position or root")


@dataclass(frozen=True, slots=True)
class Write:
    previous: Position | None
    copying: Position | None
    copied_value: bytes | None
    increment: Increment


def update(arity, header, event, proof):
    require(type(event) is Event and type(proof) is Write,"invalid copying transition")
    verify_point(arity,header,event.slot,event.old,proof.previous)
    move = migration(header,event.slot)
    second = VACANT
    if move is not None:
        verify_point(arity,header,move,proof.copied_value,proof.copying)
        second = cell(move,proof.copied_value)
    else:
        require(proof.copied_value is None and proof.copying is None,"unexpected copy")
    leaf = row_hash(cell(event.slot,event.new),second)
    root = verify_increment(STREAM,header.active.size,header.active.root,leaf,proof.increment)
    return advance(arity,header,event.slot,move,End(header.active.size+1,root))


class Generation:
    def __init__(self):
        self.belt = TypedBelt(STREAM)
        self.values = []

    @property
    def end(self):
        return End(len(self.values),self.belt.root)

    def value(self, tip):
        return self.values[tip//2][tip & 1][1]

    def append(self, slot, value, move, copied):
        first = cell(slot,value)
        second = VACANT if move is None else cell(move,copied)
        self.values.append(((first,value),(second,copied)))
        return self.belt.append_leaf(row_hash(first,second))

    def open(self, tip):
        i = tip//2
        node = self.belt._get(self.belt.manager.root)
        siblings = []
        while node.left is not None:
            if i < node.left.stop:
                siblings.append((False,node.right.item))
                node = node.left
            else:
                siblings.append((True,node.left.item))
                node = node.right
        require(node.start == i,"native position lookup differs")
        return Position(self.values[i][1-(tip & 1)][0],tuple(reversed(siblings)))


class Table:
    def __init__(self, arity, rows=()):
        checked_rows(arity,rows,allow_absent=False)
        require(arity > 0 and arity.bit_count()==1,"invalid local table capacity")
        self.arity = arity
        self.old, self.active = Generation(), Generation()
        occupied = tips = 0
        for i,(slot,value) in enumerate(rows):
            occupied |= 1 << slot
            tips = store_tip(arity,tips,slot,2*i)
            self.old.append(slot,value,None,None)
        self.header = Header(occupied,occupied,tips,max(1,len(rows)),self.old.end,EMPTY)

    def get(self, slot, *, proof=False):
        require(type(slot) is int and 0 <= slot < self.arity,"slot outside table")
        if not self.header.occupied & (1 << slot):
            return ABSENT,None
        gen = self.old if self.header.old_slots & (1 << slot) else self.active
        tip = self.header.tip(self.arity,slot)
        return gen.value(tip),gen.open(tip) if proof else None

    def write(self, slot, value, *, proof=False):
        prior = self.header
        old, prev = self.get(slot,proof=proof)
        move = migration(prior,slot)
        copied, opened = self.get(move,proof=proof) if move is not None else (None,None)
        inc = self.active.append(slot,value,move,copied)
        self.header = advance(self.arity,prior,slot,move,self.active.end)
        if prior.remaining == 1:
            self.old, self.active = self.active, Generation()
        return old, Write(prev,opened,copied,inc) if proof else None
