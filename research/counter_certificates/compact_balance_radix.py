"""Patricia-compressed balance updates with explicitly typed terminal and fork slots."""

from dataclasses import dataclass
from struct import pack

from balance_radix import BalanceRadix, Head
from balance_radix_archive import SparseRow
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Leaf:
    key: int
    head: Head


@dataclass(frozen=True, slots=True)
class Fork:
    level: int
    prefix: int
    state: bytes


class Layout(BalanceRadix):
    def prefix(self, key, level):
        low_bits = (self.depth-level)*self.bits
        return (key >> low_bits) << low_bits

    def encoded(self, child):
        if child is None:
            return b"\x00"
        size = (self.width+7)//8
        if type(child) is Leaf:
            return b"\x01"+child.key.to_bytes(size, "big")+child.head.encode()[1:]
        return b"\x02"+pack(">H", child.level)+child.prefix.to_bytes(size, "big")+child.state

    def token(self, level, slot, child):
        header = b"BRCMP001" + pack(">HBHI", self.width, self.bits, level, slot)
        return self.group.token(header + self.encoded(child))

    def default(self, level):
        return None

    def check_slot(self, level, prefix, slot, child):
        if child is None:
            return
        if type(child) is Leaf:
            ident = child.key
            require(type(child.head) is Head, "invalid compressed head")
            child.head.encode()
        else:
            require(type(child) is Fork and type(child.level) is int and
                    level < child.level < self.depth, "invalid compressed fork depth")
            ident = child.prefix
            require(type(ident) is int and self.prefix(ident, child.level) == ident,
                    "noncanonical compressed prefix")
            self.group.check(child.state)
        require(type(ident) is int and 0 <= ident < 1 << self.width and
                self.prefix(ident, level) == prefix and self.slot(ident, level) == slot,
                "descriptor outside the parent slot")

    def descends(self, child, key):
        return type(child) is Fork and self.prefix(key, child.level) == child.prefix

    def rewrite(self, root, key, path, head):
        """Return new balance, actual previous target head, and honest table edits."""
        self.group.check(root)
        self.check_key(key)
        require(type(head) is Head and type(path) is tuple and 0 < len(path) <= self.depth,
                "invalid compressed write")
        level, balance, frames = 0, root, []
        for index, old in enumerate(path):
            slot, prefix = self.slot(key, level), self.prefix(key, level)
            self.check_slot(level, prefix, slot, old)
            frames.append((level, prefix, slot, old, balance))
            if not self.descends(old, key):
                require(index+1 == len(path), "trailing compressed write hints")
                break
            level, balance = old.level, old.state
        else:
            raise ValueError("missing terminal write hint")

        previous = old.head if type(old) is Leaf and old.key == key else None
        new = Leaf(key, head)
        edits = []
        if old is not None and previous is None:
            ident = old.key if type(old) is Leaf else old.prefix
            split = self.depth-1-((ident ^ key).bit_length()-1)//self.bits
            require(level < split < (self.depth if type(old) is Leaf else old.level),
                    "invalid compressed insertion split")
            prefix = self.prefix(key, split)
            old_slot, new_slot = self.slot(ident, split), self.slot(key, split)
            state = self.group.add(self.contribution(split, old_slot, old),
                                   self.contribution(split, new_slot, new))
            edits.extend(((split, prefix, old_slot, old), (split, prefix, new_slot, new)))
            new = Fork(split, prefix, state)
        for level, prefix, slot, old, balance in reversed(frames):
            edits.append((level, prefix, slot, new))
            balance = self.group.add(balance, self.difference(level, slot, old, new))
            new = Fork(level, prefix, balance)
        return balance, previous, edits

    def open(self, root, key, tables):
        self.group.check(root)
        self.check_key(key)
        require(type(tables) is tuple and len(tables) <= self.depth, "invalid compressed opening")
        level, expected = 0, root
        for i, table in enumerate(tables):
            require(type(table) is tuple and expected != self.group.zero, "extra empty table")
            prefix = self.prefix(key, level)
            bits = self.bits if level else self.width-(self.depth-1)*self.bits
            selected, last, total = None, -1, self.group.zero
            for slot, child in table:
                require(type(slot) is int and last < slot < 1 << bits and child is not None,
                        "noncanonical compressed table")
                self.check_slot(level, prefix, slot, child)
                total = self.group.add(total, self.contribution(level, slot, child))
                if slot == self.slot(key, level):
                    selected = child
                last = slot
            require(total == expected, "compressed child table mismatch")
            if not self.descends(selected, key):
                require(i+1 == len(tables), "extra terminal tables")
                return selected.head if type(selected) is Leaf and selected.key == key else None
            level, expected = selected.level, selected.state
        require(expected == self.group.zero, "missing compressed table")
        return None


class Directory:
    def __init__(self, layout):
        self.layout = layout
        self.state = layout.group.zero
        self.rows = {(0, 0): SparseRow()}

    def _walk(self, key, full):
        self.layout.check_key(key)
        level = 0
        hints, tables = [], []
        while True:
            row = self.rows[level, self.layout.prefix(key, level)]
            if full and row:
                tables.append(tuple(zip(row.slots, row.edges)))
            child = row.get(self.layout.slot(key, level))
            hints.append(child)
            if not self.layout.descends(child, key):
                return tuple(hints), tuple(tables)
            level = child.level

    def open(self, key):
        return self._walk(key, True)[1]

    def put(self, key, head):
        hints, _ = self._walk(key, False)
        state, previous, edits = self.layout.rewrite(self.state, key, hints, head)
        for level, prefix, slot, child in edits:
            address = level, prefix
            if address not in self.rows:
                self.rows[address] = SparseRow()
            self.rows[address].set(slot, child)
        self.state = state
        return hints, previous
