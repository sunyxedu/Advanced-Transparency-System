"""Stable merge of packed short digits and rank on its packed origin bits."""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def mask(bits):
    return (1 << bits) - 1


class Layout:
    def __init__(self, bits, lanes):
        require(type(bits) is int and 1 <= bits <= 32, 'digit width')
        require(type(lanes) is int and lanes >= 1 and lanes & (lanes-1) == 0, 'lane count')
        self.bits, self.lanes = bits, lanes
        width = self.width = bits + 3
        self.word_bits = 2*lanes*width
        self.digit_mask = mask(bits)
        self.ones = sum(1 << (width*i) for i in range(lanes))
        self.sentinels = self.ones << (bits+1)
        self.swaps = []
        distance = 1
        while distance < 2*lanes:
            starts = sum(1 << (i*width) for i in range(2*lanes) if not i & distance)
            self.swaps.append((distance, starts*mask(width), starts << (width-1)))
            distance *= 2
        self.sort_stages = []
        for power in range(1, lanes.bit_length()):
            span = 1 << power
            for distance, even, guards in reversed(self.swaps[:power]):
                descending = sum(1 << (width*i+width-1) for i in range(lanes)
                                 if i & span and not i & distance)
                self.sort_stages.append((distance*width, even, guards, descending))
        self.gathers = []
        n = 1
        while n < lanes:
            even = sum(mask(n) << (width*i) for i in range(0, lanes, 2*n))
            self.gathers.append((n, even))
            n *= 2

    def exchange(self, values, shift, even, guards, descending=0):
        low, high = values & even, (values >> shift) & even
        compare = (((low | guards)-high) & guards) ^ descending
        select = compare - (compare >> (self.width-1))
        moved = (low ^ high) & select
        return values ^ (moved | (moved << shift))

    def sort_window(self, word, n):
        used = mask(n*self.width)
        word = (word & used) | (self.sentinels & ~used)
        for stage in self.sort_stages:
            word = self.exchange(word, *stage)
        return word & used

    def sorted_run(self, values):
        raw = Packed.from_values(self, values)
        runs = []
        for i, word in enumerate(raw.words):
            n = min(self.lanes, raw.size-i*self.lanes)
            part = Packed(self)
            part.size, part.words = n, [self.sort_window(word, n)]
            runs.append(part)
        if not runs:
            return raw
        while len(runs) > 1:
            upper = [merge(runs[i], runs[i+1])[0] for i in range(0, len(runs)-1, 2)]
            if len(runs) % 2:
                upper.append(runs[-1])
            runs = upper
        return runs[0]

    def merge_window(self, left, nl, right, nr):
        """Return the first lanes outputs, one side bit each and the number consumed."""
        u, w = self.lanes, self.width
        count = min(u, nl+nr)
        require(0 <= nl <= u and 0 <= nr <= u and count > 0, 'window lengths')
        # Sorted tags are (digit, side). A sentinel exceeds every real tag.
        a = ((left & mask(nl*w)) << 1) | (self.sentinels & ~mask(nl*w))
        b = (((right & mask(nr*w)) << 1) | self.ones) & mask(nr*w)
        b |= self.sentinels & ~mask(nr*w)
        for distance, even, _ in self.swaps[:-1]:
            shift = distance*w
            b = ((b & even) << shift) | ((b >> shift) & even)
        values = a | (b << (u*w))
        for distance, even, guards in reversed(self.swaps):
            values = self.exchange(values, distance*w, even, guards)
        selected = values & mask(count*w)
        side = selected & self.ones
        for n, even in self.gathers:
            side = (side & even) | ((side >> ((w-1)*n)) & (even << n))
        digits = (selected >> 1) & (self.ones*self.digit_mask)
        return digits, side, count


class Packed:
    def __init__(self, layout):
        self.p, self.words, self.size = layout, [], 0

    @classmethod
    def from_values(cls, layout, values):
        result = cls(layout)
        for value in values:
            require(type(value) is int and 0 <= value <= layout.digit_mask, 'digit')
            at = result.size % layout.lanes
            if at == 0:
                result.words.append(0)
            result.words[-1] |= value << (at*layout.width)
            result.size += 1
        return result

    def window(self, pos):
        require(0 <= pos <= self.size, 'window position')
        p = self.p
        wid, offset = divmod(pos, p.lanes)
        n = min(p.lanes, self.size-pos)
        if n == 0:
            return 0, 0
        value = self.words[wid] >> (offset*p.width)
        if offset+n > p.lanes:
            value |= self.words[wid+1] << ((p.lanes-offset)*p.width)
        return value & mask(n*p.width), n

    def at(self, pos):
        require(0 <= pos < self.size, 'packed position')
        wid, offset = divmod(pos, self.p.lanes)
        return (self.words[wid] >> (offset*self.p.width)) & self.p.digit_mask


class Bits:
    def __init__(self, width):
        self.width, self.words, self.prefix, self.size = width, [], [0], 0

    def append(self, value, count):
        require(0 < count <= self.width and 0 <= value <= mask(count), 'packed bits')
        while count:
            offset = self.size % self.width
            if offset == 0:
                self.words.append(0)
            take = min(count, self.width-offset)
            self.words[-1] |= (value & mask(take)) << offset
            self.size += take
            count -= take
            value >>= take
            if self.size % self.width == 0:
                self.prefix.append(self.prefix[-1]+self.words[-1].bit_count())

    def at(self, pos):
        require(0 <= pos < self.size, 'bit position')
        word, lane = divmod(pos, self.width)
        return (self.words[word] >> lane) & 1

    def rank1(self, stop):
        require(0 <= stop <= self.size, 'rank position')
        word, lane = divmod(stop, self.width)
        return self.prefix[word] + ((self.words[word] & mask(lane)).bit_count() if lane else 0)


def merge(left, right):
    p = left.p
    require(p is right.p, 'different layouts')
    out, routes = Packed(p), Bits(p.word_bits)
    i = j = 0
    while i < left.size or j < right.size:
        a, nl = left.window(i)
        b, nr = right.window(j)
        digits, flags, n = p.merge_window(a, nl, b, nr)
        out.words.append(digits)
        out.size += n
        routes.append(flags, n)
        from_right = flags.bit_count()
        i += n-from_right
        j += from_right
    return out, routes


class TableLayout(Layout):
    """Charged direct-index implementation with the same ordering and wire format."""

    def __init__(self, bits, lanes, max_cells):
        super().__init__(bits, lanes)
        radix = 1 << bits
        total = 0
        self.offsets = []
        for n in range(lanes+1):
            self.offsets.append(total)
            total += radix**n
        recoding = 1 << (lanes*self.width)
        self.table_cells = recoding+total+total*total
        require(type(max_cells) is int and self.table_cells <= max_cells, 'direct table capacity')
        self.states = total
        self.compact = []
        for word in range(recoding):
            dense = 0
            for i in range(lanes):
                dense |= ((word >> (i*self.width)) & self.digit_mask) << (i*bits)
            self.compact.append(dense)
        self.sorts, self.windows = [0]*total, [None]*(total*total)
        increasing = []
        for n in range(lanes+1):
            for dense in range(radix**n):
                state = self.offsets[n]+dense
                seq = [(dense >> (i*bits)) & self.digit_mask for i in range(n)]
                ordered = sorted(seq)
                word = sum(d << (i*self.width) for i, d in enumerate(ordered))
                self.sorts[state] = word
                if seq == ordered:
                    increasing.append((state, word, n))
        for a, left, nl in increasing:
            for b, right, nr in increasing:
                if nl+nr:
                    self.windows[a*total+b] = super().merge_window(left, nl, right, nr)

    def state(self, word, n):
        return self.offsets[n]+self.compact[word & mask(n*self.width)]

    def merge_window(self, left, nl, right, nr):
        require(0 <= nl <= self.lanes and 0 <= nr <= self.lanes and nl+nr > 0, 'window lengths')
        a, b = self.state(left, nl), self.state(right, nr)
        out = self.windows[a*self.states+b]
        require(out is not None, 'unsorted merge window')
        return out

    def sort_window(self, word, n):
        return self.sorts[self.state(word, n)]
