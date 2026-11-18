"""Native archive and detached spatial proofs for positional child tables."""

from dataclasses import dataclass

import bitmap_merkle as bm
import local_position_tape as tape
import position_ticket_table as table
from hash_replay_batch import ABSENT
from hash_replay_directory import Directory as BaseDirectory, PointLayout
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Read:
    header: table.Header
    proof: table.Point
    child: object


class Layout(PointLayout):
    header_type = table.Header
    read_type = Read
    verify_point = staticmethod(table.verify_point)
    update_table = staticmethod(table.update)
    snapshot_header = staticmethod(table.settled)


class Children:
    def __init__(self, entries):
        self.bitmap = sum(1 << slot for slot, _ in entries)
        self.edges = [value for _, value in entries]

    def get(self, slot):
        if self.bitmap & (1 << slot):
            return self.edges[table.rank(self.bitmap, slot)]
        return None

    def set(self, slot, value):
        pos = table.rank(self.bitmap, slot)
        if self.bitmap & (1 << slot):
            self.edges[pos] = value
        else:
            self.bitmap |= 1 << slot
            self.edges.insert(pos, value)


def next_cut(log):
    return bm.prove(log.frontier, tape.edited_slots(log.state.size + 1))


class Epoch:
    def __init__(self, cap):
        self.cap = cap
        self.records = []
        self.log = tape.Archive()
        self.window = table.EMPTY_WINDOW

    def last(self, slot):
        return self.window.last(slot, self.cap)

    def link(self, slot):
        i = self.last(slot)
        if i is None:
            return None
        return table.Link(self.records[i].first, self.log.open_cached(i)[0])

    def append(self, event, arity):
        i = self.last(event.slot)
        if i is None:
            first = event.old
        else:
            require(self.records[i].last == event.old, "archive predecessor differs")
            first = self.records[i].first
        row = tape.Record(event.slot, first, event.new)
        self.log.append(row.hash(arity))
        self.records.append(row)
        self.window = self.window.push(event.slot, self.cap, self.log.state)


class Row:
    def __init__(self, layout, entries=()):
        self.layout = layout
        self.children = Children(entries)
        values = [(j, layout.child_hash(v)) for j, v in entries]
        self.bitmap, self.base = table.base_archive(values)
        self.active = Epoch(max(1, self.base.state.size))
        self.frozen = None
        self.builders = None
        self.remaining = 0
        self.header = table.Header(self.bitmap, self.base.state, None, self.active.window)

    def audit_values(self):
        slot = (self.remaining & -self.remaining).bit_length()-1
        old = (self.base.layers[0][table.rank(self.bitmap, slot)]
               if self.bitmap & (1 << slot) else None)
        i = self.frozen.last(slot)
        value = self.frozen.records[i].last if i is not None else old
        return slot, old, i, value

    def closing(self, slot):
        audit = None
        if self.frozen is not None:
            j, old, i, value = self.audit_values()
            before, after = self.builders
            audit = table.Audit(j, before.state, after.state, old, value if i is not None else None,
                                self.frozen.log.open_cached(i)[0] if i is not None else None,
                                next_cut(before) if old is not None else None, next_cut(after))
        point = self.point(slot)
        return table.Write(audit,point.active,next_cut(self.active.log),point.frozen,point.base)

    def point(self, slot):
        base = (self.base.open_cached(table.rank(self.bitmap, slot))[0]
                if self.bitmap & (1 << slot) else None)
        return table.Point(self.active.link(slot), self.frozen.link(slot) if self.frozen else None, base)

    def read(self, slot, child):
        return Read(self.header, self.point(slot), child)

    def install(self, event, child, header):
        if self.frozen is not None:
            j, old, i, value = self.audit_values()
            before, after = self.builders
            if i is not None:
                require(self.frozen.records[i].first == (ABSENT if old is None else old),
                        "archive frozen first value differs")
            if old is not None:
                before.append(old)
            after.append(value)
            self.remaining ^= 1 << j
            if not self.remaining:
                require(before.state == self.base.state, "archive base audit differs")
                self.bitmap |= self.frozen.window.touched
                self.base, self.frozen, self.builders = after, None, None
        self.active.append(event, 1 << self.layout.bits)
        self.children.set(event.slot, child)
        if self.active.log.state.size == self.active.cap:
            require(self.frozen is None, "archive audit missed its deadline")
            self.frozen = self.active
            self.remaining = self.bitmap | self.frozen.window.touched
            self.active = Epoch(max(1, self.remaining.bit_count()))
            self.builders = tape.Archive(), tape.Archive()
        frozen = None
        if self.frozen is not None:
            before, after = self.builders
            frozen = table.Frozen(self.frozen.window, table.builder_digest(before.state, after.state))
        self.header = table.Header(self.bitmap, self.base.state, frozen, self.active.window)
        require(self.header == header, "positional table archive diverged")


class Directory(BaseDirectory):
    row_type = Row
