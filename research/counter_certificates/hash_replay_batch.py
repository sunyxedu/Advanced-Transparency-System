"""Hash-only child tables with a short chronological tail and exact closing checks."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from packed_digit_runs import require


ABSENT = sha256(b"HTEMPTY1").digest()
EMPTY_TAIL = sha256(b"HTCHAIN1").digest()


def digest(value):
    return type(value) is bytes and len(value) == 32


def base_hash(rows):
    h = sha256(b"HTTABLE1"+pack(">I",len(rows)))
    for slot,value in rows:
        h.update(pack(">I",slot)+value)
    return h.digest()


@dataclass(frozen=True, slots=True)
class Header:
    occupied: int
    base: bytes
    pending: int
    tail: bytes

    def encode(self):
        return pack(">I",self.occupied)+self.base+pack(">I",self.pending)+self.tail

    def validate(self,arity):
        require(type(self.occupied) is int and 0 <= self.occupied <= arity and
                type(self.pending) is int and 0 <= self.pending < max(1,self.occupied) and
                digest(self.base) and digest(self.tail) and (self.occupied or self.base == EMPTY.base)
                and (self.pending or self.tail == EMPTY_TAIL), "invalid table header")

    def seal(self):
        return sha256(b"HTSTATE1"+self.encode()).digest()


EMPTY = Header(0,base_hash(()),0,EMPTY_TAIL)


@dataclass(frozen=True, slots=True)
class Event:
    slot: int
    old: bytes
    new: bytes

    def extend(self,tail,arity):
        require(type(self.slot) is int and 0 <= self.slot < arity and digest(self.old) and
                digest(self.new) and self.new != ABSENT, "invalid table event")
        return sha256(b"HTDELTA1"+tail+pack(">I",self.slot)+self.old+self.new).digest()


@dataclass(frozen=True, slots=True)
class Closing:
    union: tuple       # Sorted slots with their initial value, ABSENT for new slots.
    events: tuple      # Prior chronological events in this pending batch.
    ranks: tuple       # Includes the rank of the newly appended event.


def checked_rows(arity,rows,*,allow_absent):
    require(type(rows) is tuple and len(rows) <= arity, "oversized or malformed sparse table")
    previous = -1
    for slot,value in rows:
        require(type(slot) is int and previous < slot < arity and digest(value) and
                (allow_absent or value != ABSENT), "noncanonical sparse slot")
        previous = slot


def update(arity,state,event,closing):
    state.validate(arity)
    after_tail = event.extend(state.tail,arity)
    length = state.pending+1
    if length < max(1,state.occupied):
        require(closing is None,"unexpected closing data")
        return Header(state.occupied,state.base,length,after_tail)
    require(type(closing) is Closing and type(closing.events) is tuple and
            len(closing.events) == state.pending and type(closing.ranks) is tuple and
            len(closing.ranks) == length, "missing closing events or ranks")
    rows = closing.union
    checked_rows(arity,rows,allow_absent=True)
    require(len(rows) <= state.occupied+length,"too many union slots")
    base = tuple((j,x) for j,x in rows if x != ABSENT)
    require(len(base) == state.occupied and base_hash(base) == state.base,"incorrect closing base")
    values = [v for _,v in rows]
    tail = EMPTY_TAIL
    for e,r in zip((*closing.events,event),closing.ranks):
        require(type(r) is int and 0 <= r < len(rows) and rows[r][0] == e.slot and
                values[r] == e.old,"inconsistent old slot in a closed batch")
        values[r] = e.new
        tail = e.extend(tail,arity)
    require(tail == after_tail,"closing transcript hash mismatch")
    final = tuple((j,v) for (j,_),v in zip(rows,values) if v != ABSENT)
    return Header(len(final),base_hash(final),0,EMPTY_TAIL)


def open_slot(arity,state,slot,base,events):
    state.validate(arity)
    require(type(slot) is int and 0 <= slot < arity and type(events) is tuple and
            len(events) == state.pending,"invalid queried table slot or tail")
    checked_rows(arity,base,allow_absent=False)
    require(len(base) == state.occupied and base_hash(base) == state.base,"invalid snapshot opening")
    current = next((x for j,x in base if j == slot),ABSENT)
    tail = EMPTY_TAIL
    for e in events:
        tail = e.extend(tail,arity)
        if e.slot == slot:
            require(current == e.old,"stale old value in queried slot")
            current = e.new
    require(tail == state.tail,"incomplete table tail")
    return current
