"""Write differences along a radix path and open the child tables only on a query."""

from dataclasses import dataclass
from hashlib import sha256
from struct import Struct, pack

from packed_digit_runs import require


def wrapped_digest(digest):
    """Encode a present 32-byte digest distinctly from the all-zero empty-state field."""
    require(type(digest) is bytes and len(digest) == 32,"invalid wrapped digest")
    return digest + bytes([int(digest == bytes(32))]) + bytes(95)


class VectorHash:
    """Finite hash-to-vector profile for checking the relation, with no security estimate."""

    words = Struct("<16Q")
    mask = (1 << 64) - 1
    zero = bytes(words.size)

    def check(self, value):
        require(type(value) is bytes and len(value) == self.words.size, "invalid group element")

    def token(self, message):
        seed = sha256(b"BRATOM01" + message).digest()
        return b"".join(sha256(b"BREXPD01" + seed + bytes([i])).digest() for i in range(4))

    def add(self, left, right):
        return self.words.pack(*((a+b) & self.mask for a, b in
                                 zip(self.words.unpack(left), self.words.unpack(right))))

    def subtract(self, left, right):
        return self.words.pack(*((a-b) & self.mask for a, b in
                                 zip(self.words.unpack(left), self.words.unpack(right))))


@dataclass(frozen=True, slots=True)
class Head:
    last: int  # One-based source ordinal; the genesis head has a separate encoding.
    count: int
    posting: bytes

    def encode(self):
        require(type(self.last) is int and type(self.count) is int and
                0 < self.count <= self.last < 1 << 64 and
                type(self.posting) is bytes and len(self.posting) == 32, "invalid posting head")
        return b"\x01" + pack(">QQ", self.last, self.count) + self.posting


@dataclass(frozen=True, slots=True)
class WritePath:
    interior: tuple
    head: Head | None


class BalanceRadix:
    def __init__(self, width, digit_bits, group=None):
        require(type(width) is int and type(digit_bits) is int and
                1 <= width <= 65535 and 1 <= digit_bits <= min(32, width), "invalid radix width")
        self.width = width
        self.bits = digit_bits
        self.depth = (width + digit_bits - 1) // digit_bits
        self.group = VectorHash() if group is None else group

    def check_key(self, key):
        require(type(key) is int and 0 <= key < 1 << self.width, "invalid routed key")

    def shifts(self, key):
        self.check_key(key)
        return tuple(self.slot(key, level) for level in range(self.depth))

    def slot(self, key, level):
        return (key >> ((self.depth-1-level)*self.bits)) & ((1 << self.bits)-1)

    def default(self, level):
        return None if level == self.depth - 1 else self.group.zero

    def token(self, level, slot, child):
        if level == self.depth - 1:
            require(child is None or type(child) is Head, "invalid terminal state")
            body = b"\x00" if child is None else child.encode()
        else:
            self.group.check(child)
            body = child
        return self.group.token(pack(">HBHI", self.width, self.bits, level, slot) + body)

    def difference(self, level, slot, old, new):
        return self.group.subtract(self.token(level, slot, new), self.token(level, slot, old))

    def contribution(self, level, slot, child):
        return self.difference(level, slot, self.default(level), child)

    def update_states(self, root, key, old, new_head):
        """Return new states by depth. The caller checks the actual posting append."""
        self.group.check(root)
        slots = self.shifts(key)
        require(type(old) is WritePath and type(old.interior) is tuple and
                len(old.interior) == self.depth - 1 and type(new_head) is Head, "invalid write path")
        previous = (root, *old.interior, old.head)
        states = [None] * self.depth + [new_head]
        for level in reversed(range(self.depth)):
            self.group.check(previous[level])
            delta = self.difference(level, slots[level], previous[level+1], states[level+1])
            states[level] = self.group.add(previous[level], delta)
        return states

    def open(self, root, key, tables):
        """Open a selected head or verified absence under an authenticated source state."""
        self.group.check(root)
        slots = self.shifts(key)
        require(type(tables) is tuple and len(tables) <= self.depth, "invalid radix opening")
        expected = root
        for level, slot in enumerate(slots):
            if expected == self.group.zero:
                require(len(tables) == level, "extra empty-path tables")
                return None
            require(level < len(tables) and type(tables[level]) is tuple, "missing radix table")
            selected = self.default(level)
            total = self.group.zero
            previous = -1
            bits = self.width - (self.depth-1)*self.bits if level == 0 else self.bits
            for j, child in tables[level]:
                require(type(j) is int and previous < j < 1 << bits and
                        child != self.default(level), "noncanonical sparse radix table")
                total = self.group.add(total, self.contribution(level, j, child))
                if j == slot:
                    selected = child
                previous = j
            require(total == expected, "child balances do not open the parent")
            expected = selected
        require(len(tables) == self.depth, "incomplete terminal opening")
        return expected
