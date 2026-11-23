"""One chronological posting root with alphabetic level directories and a persistent two-ended point budget."""

from dataclasses import dataclass

from finger_posting import Part
import nested_postings as native
import nested_terminal as terminal
from packed_digit_runs import require


def omega_length(d):
    require(type(d) is int and d >= 1, "invalid positive ordinal")
    length = 1
    while d > 1:
        width = d.bit_length()
        length += width
        d = width - 1
    return length


def default_budget(d):
    return 1 + omega_length(d)


class Codebook:
    """Allocate ordered binary slots from the budget at public dyadic distances, without using an unknown final count."""
    def __init__(self, budget=default_budget):
        self.budget = budget
        self.slots = []
        self.end = self.end_width = 0
        self.prior_budget = 0

    def at(self, level):
        while len(self.slots) <= level:
            j = len(self.slots)
            target = self.budget(1 << max(0, j - 2))
            require(type(target) is int and target >= self.prior_budget, "invalid monotone point budget")
            self.prior_budget = target
            length = 4 + min(target - j, 2 * j.bit_length())
            require(length > 0, "inadmissible level budget")
            if length >= self.end_width:
                start = self.end << (length - self.end_width)
            else:
                step = 1 << (self.end_width - length)
                start = (self.end + step - 1) // step
            require(start < 1 << length, "alphabetic level slots exhausted")
            self.slots.append((1 << length) | start)
            self.end, self.end_width = start + 1, length
        return self.slots[level]


class Levels:
    def __init__(self, codebook, join, *, reverse):
        self.book, self.join, self.reverse = codebook, join, reverse
        self.present = {}

    def put(self, level, node):
        address = self.book.at(level)
        self.present[address] = node
        while address > 1:
            sibling = self.present.get(address ^ 1)
            if sibling is not None:
                if bool(address & 1) != self.reverse:
                    node = self.join(sibling, node)
                else:
                    node = self.join(node, sibling)
            address //= 2
            self.present[address] = node

    @property
    def head(self):
        return self.present.get(1)


@dataclass(frozen=True, slots=True)
class Digit:
    value: object
    double: bool


class Tail:
    """Bijective binary counter, with older heights on the chronological left of the directory."""
    def __init__(self, codebook, join):
        self.directory = Levels(codebook, join, reverse=True)
        self.digits = []
        self.join = join

    def append(self, value):
        i = 0
        while i < len(self.digits) and self.digits[i].double:
            outbound = self.digits[i].value
            self.digits[i] = Digit(value, False)
            self.directory.put(i, value)
            value = outbound
            i += 1
        if i == len(self.digits):
            self.digits.append(Digit(value, False))
        else:
            value = self.join(self.digits[i].value, value)
            self.digits[i] = Digit(value, True)
        self.directory.put(i, value)


class Archive:
    def __init__(self, codebook=None):
        self.book = codebook or Codebook()
        self.base = Levels(self.book, self.join, reverse=False)
        self.active = Tail(self.book, self.join)
        self.spare = Tail(self.book, self.join)
        self.perfect = []
        self.next_block = self.root = None
        self.boundary = 1
        self.count = self.joins = self.maximum = 0

    def join(self, left, right):
        self.joins += 1
        return native.Node.branch(left, right)

    def append(self, p, original_leaf):
        self.append_node(native.Node.single(p, original_leaf))

    def append_node(self, value):
        require(self.root is None or self.root.ref.last < value.ref.first, "nonchronological authenticated source")
        start = self.joins
        self.count += 1
        if self.count == 1:
            self.base.put(0, value)
            self.root = value
            return
        if self.count == 2:
            self.active.append(value)
            self.next_block = value
        else:
            self.spare.append(value)
            carry = value
            j = self.count - 2 * self.boundary - 1
            while j & 1:
                carry = self.join(self.perfect.pop(), carry)
                j //= 2
            self.perfect.append(carry)
            if self.count == 4 * self.boundary:
                require(len(self.perfect) == 1, "incomplete next frozen dyadic block")
                self.base.put(self.boundary.bit_length(), self.next_block)
                self.boundary *= 2
                self.next_block = self.perfect.pop()
                self.active, self.spare = self.spare, Tail(self.book, self.join)
            else:
                self.active.append(value)
        self.root = self.join(self.base.head, self.active.directory.head)
        self.maximum = max(self.maximum, self.joins - start)

    def part(self):
        return Part(self.root, terminal.one(self.root.ref))
