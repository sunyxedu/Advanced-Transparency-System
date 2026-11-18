"""Compressed keyed directory with stateful hash-only writes and detachable change proofs."""

from dataclasses import dataclass

from balance_radix import Head
from compact_balance_radix import Fork, Leaf
from copying_position_table import Header, Position, Table, update, verify_point
from hash_replay_directory import Directory as BaseDirectory, Hint, PointLayout
from packed_digit_runs import require
from position_ticket_directory import Children


@dataclass(frozen=True, slots=True)
class Read:
    header: Header
    proof: Position | None
    child: object


class Layout(PointLayout):
    header_type = Header
    read_type = Read
    update_table = staticmethod(update)
    verify_point = staticmethod(verify_point)

    def snapshot_header(self, rows):
        return Table(1 << self.bits,rows).header


class Row:
    def __init__(self, layout, level, entries=()):
        self.layout = layout
        self.children = Children(entries)
        self.table = Table(layout.arity(level),tuple((i,layout.child_hash(c)) for i,c in entries))

    @property
    def header(self):
        return self.table.header

    def read(self, slot, child):
        value, proof = self.table.get(slot,proof=True)
        require(value == self.layout.child_hash(child),"directory child and local row differ")
        return Read(self.header,proof,child)


class Directory(BaseDirectory):
    def __init__(self, layout):
        self.layout = layout
        self.rows = {(0,0):Row(layout,0)}

    def put(self, key, head, *, proof=False):
        """The replaying manager reads its own entries. Stateless verification can request the paths."""
        routes = self.layout.routes
        routes.check_key(key)
        require(type(head) is Head,"invalid posting head")
        head.encode()
        level, path = 0, []
        while True:
            prefix = routes.prefix(key,level)
            row = self.rows[level,prefix]
            slot = routes.slot(key,level)
            old = row.children.get(slot)
            path.append((row,level,prefix,slot,old))
            if not routes.descends(old,key):
                break
            level = old.level
        prior = old.head if type(old) is Leaf and old.key == key else None
        new = Leaf(key,head)
        if old is not None and prior is None:
            new,entries = self.layout.fork(key,level,old,new)
            at = (new.level,new.prefix)
            require(at not in self.rows,"duplicate copied-table fork")
            self.rows[at] = Row(self.layout,new.level,entries)
        result = []
        for row,level,prefix,slot,old in reversed(path):
            before = row.header
            actual, change = row.table.write(slot,self.layout.child_hash(new),proof=proof)
            require(actual == self.layout.child_hash(old),"wrong previous directory child")
            if proof:
                result.append(Hint(before,old,change))
            row.children.set(slot,new)
            new = Fork(level,prefix,row.header.seal())
        return tuple(reversed(result)),prior
