"""Sampled increasing postings from local positions to their parent stream."""

from packed_digit_runs import mask, require


class Gaps:
    def __init__(self, width, stride):
        require(width > 0 and stride > 0, 'postings geometry')
        self.width, self.stride = width, stride
        self.words, self.samples = [], []
        self.bits = self.size = 0
        self.last = -1

    def append(self, position):
        require(type(position) is int and self.last < position < 1 << self.width, 'posting order')
        if self.size % self.stride == 0:
            self.samples.append((self.bits, self.last))
        gap = position-self.last
        low = gap.bit_length()-1
        value = (1 | ((gap-(1 << low)) << 1)) << low
        remaining = 2*low+1
        while remaining:
            offset = self.bits % self.width
            if offset == 0:
                self.words.append(0)
            take = min(remaining, self.width-offset)
            self.words[-1] |= (value & mask(take)) << offset
            value >>= take
            remaining -= take
            self.bits += take
        self.last = position
        self.size += 1

    def next_gap(self, bit):
        word, lane = divmod(bit, self.width)
        # A positive gap occupies at most 2*width+1 bits even at the horizon.
        window = 0
        for j in range(min(4, len(self.words)-word)-1, -1, -1):
            window = (window << self.width) | self.words[word+j]
        window >>= lane
        low = (window & -window).bit_length()-1
        require(0 <= low <= self.width, 'invalid stored gap')
        return (1 << low)+((window >> (low+1)) & mask(low)), bit+2*low+1

    def select(self, index):
        require(type(index) is int and 0 <= index < self.size, 'posting index')
        sample, offset = divmod(index, self.stride)
        bit, value = self.samples[sample]
        for _ in range(offset+1):
            gap, bit = self.next_gap(bit)
            value += gap
        return value

    def rank(self, stop):
        """Count the stored parent positions strictly below stop."""
        require(type(stop) is int and 0 <= stop <= 1 << self.width, 'posting boundary')
        if not self.size or stop == 0:
            return 0
        lo, hi = self.sample_range(stop)
        while lo+1 < hi:
            mid = (lo+hi)//2
            if self.samples[mid][1] < stop:
                lo = mid
            else:
                hi = mid
        bit, value = self.samples[lo]
        count = lo*self.stride
        until = min(count+self.stride, self.size)
        while count < until:
            gap, bit = self.next_gap(bit)
            value += gap
            if value >= stop:
                break
            count += 1
        return count

    def sample_range(self, stop):
        return 0, len(self.samples)


class PrefixPositions:
    """Stable dense slot allocation makes child prefix numbers direct addresses."""

    def __init__(self, width, digit_bits, stride):
        require(0 < digit_bits <= width, 'digit width')
        self.width, self.digit_bits, self.stride = width, digit_bits, stride
        self.depth = (width+digit_bits-1)//digit_bits
        self.edges = [[] for _ in range(self.depth)]
        self.rows = self.slots = 0

    def prefix(self, slot, depth):
        return slot >> ((self.depth-depth)*self.digit_bits)

    def make_edge(self):
        return Gaps(self.width, self.stride)

    def append(self, slot):
        require(type(slot) is int and 0 <= slot <= self.slots and self.rows < 1 << self.width,
                'row or dense slot capacity')
        position = self.rows
        for depth, level in enumerate(self.edges, 1):
            child = self.prefix(slot, depth)
            if child == len(level):
                level.append(self.make_edge())
            posting = level[child]
            posting.append(position)
            position = posting.size-1
        self.rows += 1
        self.slots = max(self.slots, slot+1)
        return position+1

    def count(self, depth, prefix):
        if depth == 0:
            return self.rows
        level = self.edges[depth-1]
        return level[prefix].size if prefix < len(level) else 0

    def ordinal(self, depth, prefix, position):
        require(0 <= depth <= self.depth and 0 <= position < self.count(depth, prefix),
                'prefix position')
        while depth:
            position = self.edges[depth-1][prefix].select(position)
            prefix >>= self.digit_bits
            depth -= 1
        return position

    def lengths(self, slot, stop):
        require(type(slot) is int and 0 <= slot < self.slots and type(stop) is int and
                0 <= stop <= self.rows, 'historical row path')
        lengths = [stop]
        for depth, level in enumerate(self.edges, 1):
            child = self.prefix(slot, depth)
            lengths.append(level[child].rank(lengths[-1]))
        return lengths
