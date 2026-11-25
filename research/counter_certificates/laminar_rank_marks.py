"""Chronological occurrence marks for certified lower bounds on prefix counts."""

from dataclasses import dataclass
from math import isqrt

from laminar_rank_budget import best_widths
from packed_digit_runs import require


SCHEMES = ('none','absolute','sample','mixed','mixed2','mixed3','mixed4')


class Bits:
    def __init__(self):
        self.data = bytearray()
        self.tail = self.used = 0

    def put(self, value, width):
        self.tail = (self.tail << width) | value
        self.used += width
        while self.used >= 8:
            self.used -= 8
            self.data.append(self.tail >> self.used)
            self.tail &= (1 << self.used) - 1

    def wire(self):
        return bytes(self.data) + (bytes([self.tail << (8-self.used)]) if self.used else b'')


class BitReader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def get(self, width):
        end = self.pos + width
        require(end <= len(self.data)*8, 'truncated rank field')
        first, last = self.pos // 8, (end+7)//8
        value = int.from_bytes(self.data[first:last], 'big') >> ((-end) % 8)
        self.pos = end
        return value & ((1 << width)-1)

    def finish(self):
        require((self.pos+7)//8 == len(self.data) and not self.get((-self.pos) % 8), 'noncanonical rank padding')


@dataclass(frozen=True)
class Mark:
    value: int
    width: int
    absolute: bool = False

    def after(self, previous, key_rank):
        lower = max(previous + 1, key_rank)
        if self.absolute:
            require(self.value >= lower, 'inconsistent local absolute rank')
            return self.value
        modulus = 1 << self.width
        return lower + (self.value-lower) % modulus


class Codec:
    """Word-limited local ranks. Each authenticated mark is absolute or one residue."""
    def __init__(self, scheme, height=256, word=64):
        require(scheme in SCHEMES and 1 <= height <= 512 and 1 <= word <= 128,
                'invalid rank profile')
        self.scheme, self.height, self.word = scheme, height, word
        self.cap = min(word, (max(2, height, word)-1).bit_length())
        self.widths = []
        offset = 0
        while offset < word:
            width = min(word-offset, max(2, isqrt(1 << offset)))
            self.widths.append((offset, width))
            offset += width
        if scheme.startswith('mixed') and scheme!='mixed':
            self.widths,_=best_widths(word,min(word,int(scheme[-1])))

    def put(self, bits, rank):
        if self.scheme == 'absolute':
            bits.put(rank, self.word)
        elif self.scheme == 'sample':
            trailing = (rank & -rank).bit_length()-1
            if trailing < self.cap:
                bits.put(1, trailing+1)
            else:
                bits.put(0, self.cap)
                bits.put(rank, self.word)
        elif self.scheme.startswith('mixed'):
            for offset, width in self.widths:
                digit = (rank >> offset) & ((1 << width)-1)
                bits.put(digit, width)
                if digit:
                    return

    def get(self, bits):
        if self.scheme == 'none':
            return Mark(0, 0)
        if self.scheme == 'absolute':
            rank = bits.get(self.word)
            require(rank, 'zero absolute mark')
            return Mark(rank, self.word, True)
        if self.scheme == 'sample':
            for v in range(self.cap):
                if bits.get(1):
                    return Mark(1 << v, v+1)
            rank = bits.get(self.word)
            require(rank and not rank % (1 << self.cap), 'incorrect sample phase')
            return Mark(rank, self.word, True)
        for offset, width in self.widths:
            digit = bits.get(width)
            if digit:
                limit = offset + width
                return Mark(digit << offset, limit, limit == self.word)
        raise ValueError('zero mixed mark')

    def witness(self, count):
        """Local 1-based row ordinals that prove this lower bound from a true stream."""
        require(0 <= count < 1 << self.word and self.scheme != 'none', 'unsupported local count')
        if not count:
            return []
        if self.scheme == 'absolute':
            return [count]
        if self.scheme == 'sample':
            digits = [(self.cap, self.word-self.cap), *((i, 1) for i in reversed(range(self.cap)))]
        else:
            digits = reversed(self.widths)
        result, partial = [], 0
        for offset, width in digits:
            part = count & (((1 << width)-1) << offset)
            if part:
                partial += part
                result.append(partial)
        return result

    def encode(self, runs):
        """Repeated local ranks on a compressed source trie can share an encoding."""
        if self.scheme == 'none':
            return b''
        dense, short = Bits(), Bits()
        end = 0
        width = (self.height-1).bit_length()
        for stop, rank in runs:
            require(end < stop <= self.height and 0 < rank < 1 << self.word, 'invalid source counter run')
            short.put(stop-1, width)
            self.put(short, rank)
            for _ in range(stop-end):
                self.put(dense, rank)
            end = stop
        require(end == self.height, 'incomplete source rank field')
        dense, short = dense.wire(), short.wire()
        return b'\x01'+short if len(short)<len(dense) else b'\x00'+dense

    def decode_at(self, wire, depth):
        require(1 <= depth <= self.height, 'prefix depth outside route')
        if self.scheme == 'none':
            require(not wire, 'unexpected unmarked data')
            return Mark(0, 0)
        require(wire and wire[0] in (0, 1), 'bad rank field')
        bits = BitReader(wire[1:])
        width = (self.height-1).bit_length()
        end, answer = 0, None
        while end < self.height:
            stop = bits.get(width)+1 if wire[0] else end+1
            require(end < stop <= self.height, 'invalid rank run')
            mark = self.get(bits)
            if end < depth <= stop:
                answer = mark
            end = stop
        bits.finish()
        return answer
