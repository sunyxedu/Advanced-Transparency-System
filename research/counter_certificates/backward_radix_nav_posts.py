"""Append-only parent ordinals. Small Elias--Fano blocks, exact rank and select."""

from bisect import bisect_right
from dataclasses import dataclass


def select_bit(bits, rank):
    """Position of the zero-based rank-th set bit in at most three address words."""
    lo, hi = rank, bits.bit_length() - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if (bits & ((1 << (mid + 1)) - 1)).bit_count() > rank:
            hi = mid
        else:
            lo = mid + 1
    return lo


@dataclass(frozen=True, slots=True)
class Block:
    base: int
    bits: int
    high: int
    low: int

    @classmethod
    def encode(cls, values):
        base = values[0]
        count = len(values)
        span = values[-1] - base - (count - 1)
        bits = max(0, ((span + 1) // count).bit_length() - 1)
        mask = (1 << bits) - 1
        high = low = 0
        for i, value in enumerate(values):
            hole = value - base - i
            high |= 1 << (i + (hole >> bits))
            low |= (hole & mask) << (i * bits)
        return cls(base, bits, high, low)

    def select(self, i):
        upper = select_bit(self.high, i) - i
        return self.base + i + (upper << self.bits) + ((self.low >> (i * self.bits)) & ((1 << self.bits) - 1))

    def last(self, count):
        upper = self.high.bit_length() - count
        return self.base + count - 1 + (upper << self.bits) + ((self.low >> ((count - 1) * self.bits)) & ((1 << self.bits) - 1))


class Samples:
    """Exact predecessor on every w-th block maximum, with increasing insertions."""

    def __init__(self, word_bits):
        self.width = word_bits
        self.prefixes = {}
        self.size = 0

    def append(self, value):
        for length in range(self.width + 1):
            prefix = (1 << length) | (value >> (self.width - length))
            record = self.prefixes.get(prefix)
            if record is None:
                self.prefixes[prefix] = [self.size, self.size]
            else:
                record[1] = self.size
        self.size += 1

    def rank(self, value):
        lo, hi = 0, self.width
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if ((1 << mid) | (value >> (self.width - mid))) in self.prefixes:
                lo = mid
            else:
                hi = mid - 1
        prefix = (1 << lo) | (value >> (self.width - lo))
        first, last = self.prefixes[prefix]
        if lo == self.width or (value >> (self.width - lo - 1)) & 1:
            return last + 1
        return first


class Posting:
    __slots__ = ("cap", "width", "identity", "blocks", "maxima", "tail", "samples")

    def __init__(self, cap, width, identity=0):
        self.cap = cap
        self.width = width
        self.identity = identity
        self.blocks = []
        self.maxima = []
        self.tail = []
        self.samples = None

    def __len__(self):
        return self.identity + len(self.blocks) * self.cap + len(self.tail)

    def append(self, value):
        if not self.blocks and not self.tail and value == self.identity + 1:
            self.identity = value
            return
        last = self.tail[-1] if self.tail else (self.maxima[-1] if self.maxima else self.identity)
        if value <= last:
            raise ValueError("non-increasing parent ordinal")
        self.tail.append(value)
        if len(self.tail) == self.cap:
            self.blocks.append(Block.encode(self.tail))
            self.maxima.append(value)
            self.tail.clear()
            if len(self.blocks) % self.width == 0:
                if self.samples is None:
                    self.samples = Samples(self.width)
                self.samples.append(value)

    def select(self, rank):
        if rank <= self.identity:
            return rank
        group, at = divmod(rank - self.identity - 1, self.cap)
        if group == len(self.blocks):
            return self.tail[at]
        return self.blocks[group].select(at)

    def rank(self, value):
        if value <= self.identity:
            return value
        lo = self.samples.rank(value) * self.width if self.samples else 0
        hi = min(len(self.maxima), lo + self.width)
        group = bisect_right(self.maxima, value, lo, hi)
        total = self.identity + group * self.cap
        if group == len(self.blocks):
            return total + bisect_right(self.tail, value)
        block = self.blocks[group]
        left, right = 0, self.cap
        while left < right:
            mid = (left + right) // 2
            if block.select(mid) <= value:
                left = mid + 1
            else:
                right = mid
        return total + left
