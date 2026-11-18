"""A checked snapshot with at most two addressable epochs of child updates."""

from dataclasses import dataclass
from hashlib import sha256

import bitmap_merkle as bm
import local_position_tape as tape
from hash_replay_batch import ABSENT, Event, checked_rows, digest
from packed_digit_runs import require
from peak_endpoints import mask_bytes


def rank(bitmap, slot):
    return (bitmap & ((1 << slot) - 1)).bit_count()


def width(cap):
    return max(1, (cap - 1).bit_length())


@dataclass(frozen=True, slots=True)
class Window:
    touched: int
    tips: int
    rows: tape.Tape

    def last(self, slot, cap):
        if not self.touched & (1 << slot):
            return None
        bits = width(cap)
        ordinal = (self.tips >> (slot * bits)) & ((1 << bits) - 1)
        require(ordinal < self.rows.size, "local position is outside its epoch")
        return ordinal

    def push(self, slot, cap, rows):
        bits = width(cap)
        shift = slot * bits
        field = ((1 << bits) - 1) << shift
        return Window(self.touched | (1 << slot),
                      (self.tips & ~field) | (self.rows.size << shift), rows)

    def encode(self):
        return mask_bytes(self.touched) + mask_bytes(self.tips) + self.rows.encode()

    def check(self, arity, cap):
        require(type(self.touched) is int and 0 <= self.touched < 1 << arity and
                type(self.tips) is int and 0 <= self.tips < 1 << (arity * width(cap)) and
                type(self.rows) is tape.Tape and self.touched.bit_count() <= self.rows.size <= cap
                and bool(self.touched) == bool(self.rows.size) and
                (self.rows.size or self == EMPTY_WINDOW), "invalid positional epoch")


EMPTY_WINDOW = Window(0, 0, tape.EMPTY)


def builder_digest(old, new):
    return sha256(b"LPBUILD1" + old.encode() + new.encode()).digest()


EMPTY_BUILD = builder_digest(tape.EMPTY, tape.EMPTY)


@dataclass(frozen=True, slots=True)
class Frozen:
    window: Window
    work: bytes


@dataclass(frozen=True, slots=True)
class Header:
    bitmap: int
    base: tape.Tape
    frozen: Frozen | None
    active: Window

    @property
    def target(self):
        return self.bitmap if self.frozen is None else self.bitmap | self.frozen.window.touched

    def encode(self):
        middle = (b"\0" if self.frozen is None else
                  b"\1" + self.frozen.window.encode() + self.frozen.work)
        return mask_bytes(self.bitmap) + self.base.encode() + middle + self.active.encode()

    def seal(self):
        return sha256(b"LPTABLE1" + self.encode()).digest()

    def check(self, arity):
        require(type(self.bitmap) is int and 0 <= self.bitmap < 1 << arity and
                type(self.base) is tape.Tape and self.base.size == self.bitmap.bit_count() and
                (self.bitmap or self.base == tape.EMPTY), "invalid base of local table")
        if self.frozen is not None:
            cap = max(1, self.base.size)
            require(type(self.frozen) is Frozen and type(self.frozen.window) is Window and
                    digest(self.frozen.work) and self.frozen.window.rows.size == cap,
                    "invalid frozen epoch")
            self.frozen.window.check(arity, cap)
        cap = max(1, self.target.bit_count())
        require(type(self.active) is Window and self.active.rows.size < cap,
                "current epoch was not frozen")
        self.active.check(arity, cap)


def base_archive(rows):
    log = tape.Archive()
    bitmap = 0
    for slot, value in rows:
        bitmap |= 1 << slot
        log.append(value)
    return bitmap, log


def settled(rows):
    checked_rows(1 << 32, rows, allow_absent=False)
    bitmap, log = base_archive(rows)
    return Header(bitmap, log.state, None, EMPTY_WINDOW)


EMPTY = settled(())


@dataclass(frozen=True, slots=True)
class Link:
    first: bytes
    proof: tape.Opening


@dataclass(frozen=True, slots=True)
class Audit:
    slot: int
    old_builder: tape.Tape
    new_builder: tape.Tape
    old_value: bytes | None
    changed_value: bytes | None
    changed_proof: tape.Opening | None
    old_cut: bm.Cut | None
    new_cut: bm.Cut


@dataclass(frozen=True, slots=True)
class Write:
    audit: Audit | None
    previous: Link | None
    cut: bm.Cut
    frozen: Link | None
    base: tape.Opening | None


@dataclass(frozen=True, slots=True)
class Point:
    active: Link | None
    frozen: Link | None
    base: tape.Opening | None


def unwind(arity, window, cap, slot, value, link, verify_jump):
    ordinal = window.last(slot, cap)
    if ordinal is None:
        require(link is None, "unexpected previous position")
        return value
    require(type(link) is Link, "missing previous position")
    row = tape.Record(slot, link.first, value)
    tape.verify(window.rows, ordinal, row.hash(arity), link.proof, verify_jump=verify_jump)
    return link.first


def sweep(arity, header, audit, verify_jump):
    """Rebuild one occupied slot in ascending order and bind both partial builders."""
    frozen = header.frozen
    if frozen is None:
        require(audit is None, "unexpected snapshot audit")
        return header.bitmap, header.base, None
    require(type(audit) is Audit and type(audit.old_builder) is tape.Tape and
            type(audit.new_builder) is tape.Tape and
            builder_digest(audit.old_builder, audit.new_builder) == frozen.work,
            "unbound snapshot work")
    slot, target = audit.slot, header.target
    require(type(slot) is int and 0 <= slot < arity and target & (1 << slot) and
            rank(target, slot) == audit.new_builder.size and
            rank(header.bitmap, slot) == audit.old_builder.size, "wrong next snapshot slot")
    old_builder, old = audit.old_builder, ABSENT
    if header.bitmap & (1 << slot):
        old = audit.old_value
        require(digest(old) and old != ABSENT, "missing old snapshot value")
        old_builder = tape.append(old_builder, old, audit.old_cut)
    else:
        require(audit.old_value is None and audit.old_cut is None, "unexpected old snapshot value")
    ordinal = frozen.window.last(slot, max(1, header.base.size))
    value = old
    if ordinal is not None:
        value = audit.changed_value
        row = tape.Record(slot, old, value)
        tape.verify(frozen.window.rows, ordinal, row.hash(arity), audit.changed_proof,
                    verify_jump=verify_jump)
    else:
        require(audit.changed_value is None and audit.changed_proof is None, "unexpected frozen row")
    new_builder = tape.append(audit.new_builder, value, audit.new_cut)
    if new_builder.size == target.bit_count():
        require(old_builder == header.base, "old snapshot reconstruction differs")
        return target, new_builder, None
    return header.bitmap, header.base, Frozen(frozen.window, builder_digest(old_builder, new_builder))


def update(arity, header, event, witness, *, verify_jump=None):
    header.check(arity)
    require(type(witness) is Write and type(event) is Event and type(event.slot) is int
            and 0 <= event.slot < arity, "invalid local table change")
    cap = max(1, header.target.bit_count())
    first = unwind(arity, header.active, cap, event.slot, event.old, witness.previous, verify_jump)
    check_origin(arity,header,event.slot,first,witness.frozen,witness.base,verify_jump)
    bitmap, base, frozen = sweep(arity, header, witness.audit, verify_jump)
    row = tape.Record(event.slot, first, event.new)
    rows = tape.append(header.active.rows, row.hash(arity), witness.cut)
    active = header.active.push(event.slot, cap, rows)
    if rows.size == cap:
        require(frozen is None, "older snapshot missed its deadline")
        frozen, active = Frozen(active, EMPTY_BUILD), EMPTY_WINDOW
    return Header(bitmap, base, frozen, active)


def check_origin(arity, header, slot, base, frozen_proof, base_proof, verify_jump):
    if header.frozen is not None:
        base = unwind(arity, header.frozen.window, max(1, header.base.size), slot, base,
                      frozen_proof, verify_jump)
    else:
        require(frozen_proof is None, "unexpected frozen row")
    if header.bitmap & (1 << slot):
        require(base != ABSENT, "missing occupied snapshot value")
        tape.verify(header.base, rank(header.bitmap, slot), base, base_proof, verify_jump=verify_jump)
    else:
        require(base == ABSENT and base_proof is None, "incorrect absent snapshot value")


def verify_point(arity, header, slot, claimed, proof, *, verify_jump=None):
    header.check(arity)
    require(type(proof) is Point and digest(claimed) and type(slot) is int and 0 <= slot < arity,
            "invalid positional table query")
    base = unwind(arity, header.active, max(1, header.target.bit_count()), slot, claimed,
                  proof.active, verify_jump)
    check_origin(arity,header,slot,base,proof.frozen,proof.base,verify_jump)
