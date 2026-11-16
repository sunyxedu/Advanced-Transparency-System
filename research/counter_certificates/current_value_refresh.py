"""Bounded rounds of current-value digests for original-cut body proofs.

The caller must derive the own-write digest and authenticate the scheduled
pre-write refresh digest. This module supplies their deterministic placement,
append commitments and detached proofs, not that source certification itself.
"""

from dataclasses import dataclass, field
from hashlib import sha256

from linear_belt import Domains, Manager, Store, verify_inclusion


def natural(x):
    return type(x) is int and x >= 0


@dataclass(frozen=True)
class Profile:
    source: bytes
    bits: int = 24
    digest_bytes: int = 32
    context: bytes = field(init=False)

    def __post_init__(self):
        assert type(self.source) is bytes and len(self.source) == 32
        assert type(self.bits) is int and 8 <= self.bits <= 56
        assert type(self.digest_bytes) is int and self.digest_bytes in (16, 32, 64)
        object.__setattr__(self, 'context', sha256(b'ats/current-value-rounds/v1\0'+
            self.source+bytes((self.bits, self.digest_bytes))).digest())

    @property
    def limit(self):
        return (1 << self.bits)-1

    def uint(self, value):
        assert natural(value) and value <= self.limit
        return value.to_bytes((self.bits+7)//8, 'big')

    def valid_value(self, value):
        return type(value) is bytes and len(value) == self.digest_bytes

    def record(self, slot, value):
        assert self.valid_value(value)
        return b'V'+self.uint(slot)+value

    def domains(self, start, capacity):
        context = sha256(b'ats/current-value-round/v1\0'+self.context+
                         self.uint(start)+self.uint(capacity)).hexdigest()
        return Domains(context, 'copy')


@dataclass(frozen=True)
class Round:
    start: int
    capacity: int
    used: int
    root: bytes


@dataclass(frozen=True)
class Snapshot:
    profile: bytes
    rows: int
    slots: int
    current: object
    previous: object


def checked(profile, pin):
    assert type(pin) is Snapshot and pin.profile == profile.context
    assert natural(pin.rows) and natural(pin.slots) and 0 <= pin.slots <= pin.rows
    assert 2*pin.rows <= profile.limit
    if pin.rows == 0:
        assert pin.slots == 0 and pin.current is pin.previous is None
        return
    assert pin.slots > 0
    current = pin.current
    for part in (current, pin.previous):
        if part is None:
            continue
        assert type(part) is Round and natural(part.start) and natural(part.capacity) and natural(part.used)
        assert 1 <= part.used <= part.capacity <= pin.slots
        assert type(part.root) is bytes and len(part.root) == 32
    assert type(current) is Round and current.start+current.used == pin.rows
    if pin.previous is None:
        assert current.start == 0 and current.capacity == current.used == 1
    else:
        previous = pin.previous
        assert previous.used == previous.capacity and previous.start+previous.capacity == current.start


def scheduled_slot(profile, pin):
    checked(profile, pin)
    if pin.current is None or pin.current.used == pin.current.capacity:
        return 0
    return pin.current.used


def selection(profile, pin, slot, ordinal):
    checked(profile, pin)
    assert natural(slot) and slot < pin.slots and natural(ordinal) and ordinal < pin.rows
    current, previous = pin.current, pin.previous
    refresh = None
    if slot < current.used:
        refresh = current.start+slot
    elif previous is not None and slot < previous.capacity:
        refresh = previous.start+slot
    # A refresh at the same source write precedes that write, so choose own.
    write, parity = (refresh, 0) if refresh is not None and refresh > ordinal else (ordinal, 1)
    part = current if write >= current.start else previous
    assert part is not None and part.start <= write < part.start+part.used
    position = 2*(write-part.start)+parity
    assert 0 <= position < 2*part.used <= 2*pin.slots
    return part, position


@dataclass(frozen=True)
class Opening:
    start: int
    position: int
    siblings: tuple


def verify(profile, pin, slot, ordinal, value, proof, work=None):
    try:
        part, position = selection(profile, pin, slot, ordinal)
        assert type(proof) is Opening and natural(proof.start) and natural(proof.position)
        assert (proof.start, proof.position) == (part.start, position) and type(proof.siblings) is tuple
        verify_inclusion(profile.domains(part.start, part.capacity), profile.record(slot, value),
                         position, 2*part.used, part.root, proof.siblings, work)
        return True
    except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
        return False


class Auditor:
    def __init__(self, profile):
        self.profile, self.pin, self.manager = profile, Snapshot(profile.context, 0, 0, None, None), None
        self.copy_records = self.copy_joins = self.completed_rounds = 0

    def append(self, slot, value, refresh_value):
        p, before = self.profile, self.pin
        target = scheduled_slot(p, before)
        assert natural(slot) and slot <= before.slots and 2*(before.rows+1) <= p.limit
        assert p.valid_value(value) and p.valid_value(refresh_value)
        if before.rows == 0:
            assert slot == 0 and value == refresh_value
        current, previous = before.current, before.previous
        fresh = current is None or current.used == current.capacity
        if fresh:
            previous = current
            current = Round(before.rows, max(1, before.slots), 0, b'')
            self.manager = self.new_manager(current)
            self.completed_rounds += int(previous is not None)
        self.begin_write(current, fresh)
        old_joins = self.manager.joins
        self.append_record(p.record(target, refresh_value))
        self.append_record(p.record(slot, value))
        current = Round(current.start, current.capacity, current.used+1, self.manager.root)
        self.copy_records += 2
        self.copy_joins += self.manager.joins-old_joins
        self.pin = Snapshot(p.context, before.rows+1, before.slots+int(slot == before.slots), current, previous)
        checked(p, self.pin)
        return self.pin

    def new_manager(self, current):
        return Manager(self.profile.domains(current.start, current.capacity), False, self.profile.limit)

    def begin_write(self, current, fresh):
        pass

    def append_record(self, payload):
        self.manager.append_leaf(self.manager.domains.leaf(payload))

    def accounting(self):
        assert self.copy_records == 2*self.pin.rows and self.copy_joins <= 5*self.copy_records
        return dict(source_rows=self.pin.rows, slots=self.pin.slots, copy_records=self.copy_records,
                    copy_internal_hashes=self.copy_joins, completed_rounds=self.completed_rounds,
                    current_manager=None if self.manager is None else self.manager.accounting())


class Provider(Auditor):
    def __init__(self, profile):
        super().__init__(profile)
        self.blocks, self.store, self.detached = [], None, False

    def new_manager(self, current):
        assert not self.detached
        if self.store is not None:
            self.store.manager.peaks = self.store.manager.regions = self.store.manager.pairs = None
        self.store = Store(self.profile.domains(current.start, current.capacity), self.profile.limit)
        return self.store.manager

    def begin_write(self, current, fresh):
        assert not self.detached and len(self.blocks) == self.pin.rows
        self.blocks.append(self.store if fresh else None)

    def append_record(self, payload):
        self.store.append(payload)

    def prove(self, pin, slot, ordinal, work=None):
        part, position = selection(self.profile, pin, slot, ordinal)
        block = self.blocks[part.start]
        assert block is not None
        return Opening(part.start, position, tuple(block.inclusion(position, 2*part.used, work)))

    def detach(self):
        if self.store is not None:
            self.store.manager.peaks = self.store.manager.regions = self.store.manager.pairs = None
        self.store = self.manager = None
        self.detached = True

    def archive_accounting(self):
        blocks = [block for block in self.blocks if block is not None]
        records = sum(block.count for block in blocks)
        mountains = sum(len(block.manager.archive) for block in blocks)
        assert len(self.blocks) == self.pin.rows and records == 2*self.pin.rows
        assert mountains <= 2*records
        return dict(handle_words=len(self.blocks), rounds=len(blocks), copy_records=records,
                    retained_mountains=mountains,
                    record_bytes=sum(sum(map(len, block.items)) for block in blocks))
