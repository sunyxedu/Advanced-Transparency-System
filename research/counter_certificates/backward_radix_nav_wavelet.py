"""A complete historical slot wavelet matrix for the bounded binary-height regime."""

from bisect import bisect_left
from functools import lru_cache
from struct import Struct

from backward_radix_nav_posts import Samples, select_bit
from backward_radix_nav_wire import bytes_for, integer
from backward_radix_rows import digit, digit_layout


MAGIC = b"BRWAV001"
HEADER = Struct(">8sBBBQQ")


def block_bits(width):
    return 8 * ((4 * width + 7) // 8)


def estimate(nav):
    n = nav.count
    step = block_bits(nav.geometry.width)
    blocks = (n + step - 1) // step
    return HEADER.size + nav.height * ((blocks + 1) * bytes_for(n) + (n + 7) // 8)


def eligible(nav):
    w, m = nav.geometry.width, nav.geometry.exponent
    radix = 1 << max(1, ((w - 1).bit_length() + m - 1) // m)
    return nav.height <= m * radix


def slot_order(nav):
    order = [0] * nav.count
    if not nav.height:
        return order
    upper = nav.geometry.width if nav.geometry.absolute else nav.geometry.step[0]
    for slot, post in enumerate(nav.lists[0, upper]):
        for rank in range(1, len(post) + 1):
            if nav.geometry.absolute:
                global_id = post.select(rank)
            else:
                global_id = nav._lift(0, slot, rank)
            order[global_id - 1] = slot
    return order


def write(nav, path):
    n, h, w = nav.count, nav.height, nav.geometry.width
    addr, step = bytes_for(n), block_bits(w)
    blocks = (n + step - 1) // step
    order = slot_order(nav)
    with open(path, "wb") as out:
        out.write(HEADER.pack(MAGIC, nav.geometry.profile, nav.geometry.exponent, w, n, nav.slots))
        for bit in range(h - 1, -1, -1):
            plane = bytearray((n + 7) // 8)
            zero, one = [], []
            totals = bytearray(integer(0, addr))
            for i, slot in enumerate(order):
                if slot & (1 << bit):
                    plane[i >> 3] |= 1 << (i & 7)
                    one.append(slot)
                else:
                    zero.append(slot)
                if (i + 1) % step == 0 or i + 1 == n:
                    totals.extend(integer(len(one), addr))
            out.write(totals)
            out.write(plane)
            order = zero + one
    return dict(file_bytes=estimate(nav), codec="wavelet", header_bytes=HEADER.size,
                offset_bytes=h * (blocks + 1) * addr, payload_bytes=h * ((n + 7) // 8),
                binary_heights=h, block_bits=step, within_jump_budget=eligible(nav))


class WaveletNavigation:
    def __init__(self, source, indexed, cache_lists):
        self.source = source
        magic, self.profile, exponent, self.width, self.count, self.slots = HEADER.unpack(source.read(0, HEADER.size))
        if (magic != MAGIC or not 2 <= self.width <= 64 or self.count >= 1 << self.width or
                self.slots > self.count or not 1 <= self.profile <= 64 or not 1 <= exponent <= 64):
            raise ValueError("invalid wavelet history")
        self.exponent = exponent
        self.height = max(0, self.slots - 1).bit_length()
        self.addr = bytes_for(self.count)
        self.step = block_bits(self.width)
        self.blocks = (self.count + self.step - 1) // self.step
        self.plane_bytes = (self.count + 7) // 8
        self.directory_bytes = (self.blocks + 1) * self.addr
        self.level_bytes = self.directory_bytes + self.plane_bytes
        if source.size != HEADER.size + self.height * self.level_bytes:
            raise ValueError("incorrect wavelet file size")
        self.zeros = []
        self.samples = {}
        self.rank_tables = [] if indexed else None
        self._block = lru_cache(maxsize=cache_lists)(self._read_block)
        for level in range(self.height):
            if indexed:
                start = HEADER.size + level*self.level_bytes
                packed = source.read(start,self.directory_bytes)
                ones = [int.from_bytes(packed[i:i+self.addr],"little") for i in range(0,len(packed),self.addr)]
                zero = [min(self.count,i*self.step)-v for i,v in enumerate(ones)]
                self.rank_tables.append((zero,ones))
            if self._count(level,0):
                raise ValueError("invalid initial wavelet rank")
            total = self._count(level,self.blocks)
            if total > self.count:
                raise ValueError("impossible wavelet cell count")
            self.zeros.append(self.count - total)
            if indexed and self.blocks >= self.width:
                for bit in (0,1):
                    index = Samples(self.width)
                    for boundary in range(self.width,self.blocks + 1,self.width):
                        ones = self._count(level,boundary)
                        end = min(self.count,boundary*self.step)
                        index.append(ones if bit else end-ones)
                    self.samples[level,bit] = index
        self.startup_reads, self.startup_bytes = source.calls, source.bytes

    def _count(self, level, boundary):
        if self.rank_tables is not None:
            return self.rank_tables[level][1][boundary]
        pos = HEADER.size + level * self.level_bytes + boundary * self.addr
        return self.source.number(pos,self.addr)

    def _read_block(self, level, block):
        offset = block * (self.step // 8)
        length = min(self.step // 8, self.plane_bytes - offset)
        pos = HEADER.size + level * self.level_bytes + self.directory_bytes + offset
        return self.source.number(pos,length), self._count(level,block)

    def _ones(self, level, end):
        if not end:
            return 0
        if end == self.count:
            return self.count - self.zeros[level]
        block, local = divmod(end, self.step)
        word, prev = self._block(level,block)
        return prev + (word & ((1 << local) - 1)).bit_count()

    def _select(self, level, bit, rank):
        left, right = 0, self.blocks
        index = self.samples.get((level,bit))
        if index is not None:
            left = index.rank(rank - 1) * self.width
            right = min(right,left + self.width)
        if self.rank_tables is not None:
            left = bisect_left(self.rank_tables[level][bit],rank,left+1,right+1)-1
        else:
            while right - left > 1:
                mid = (left + right) // 2
                ones = self._count(level,mid)
                prev = ones if bit else min(self.count,mid*self.step) - ones
                if prev < rank:
                    left = mid
                else:
                    right = mid
        word, prev = self._block(level,left)
        if not bit:
            prev = left*self.step - prev
            real = min(self.step,self.count - left*self.step)
            word ^= (1 << real) - 1
        return left*self.step + select_bit(word,rank-prev-1)

    def _global(self, index, depth, group):
        for level in range(depth - 1,-1,-1):
            bit = (group >> (depth - level - 1)) & 1
            rank = index - (self.zeros[level] if bit else 0) + 1
            index = self._select(level,bit,rank)
        return index + 1

    def previous(self, end, z, group):
        lo, hi = 0, end
        depth = self.height - z
        for level in range(depth):
            bit = (group >> (depth - level - 1)) & 1
            a, b = self._ones(level,lo), self._ones(level,hi)
            if bit:
                lo, hi = self.zeros[level] + a, self.zeros[level] + b
            else:
                lo, hi = lo - a, hi - b
            if lo == hi:
                return 0
        return self._global(hi-1,depth,group)

    def slot_at(self, seq):
        if not 1 <= seq <= self.count:
            raise ValueError("unknown original state row")
        index = seq - 1
        value = 0
        for level in range(self.height):
            block, bit = divmod(index,self.step)
            word, prev = self._block(level,block)
            selected = (word >> bit) & 1
            ones = prev + (word & ((1 << bit) - 1)).bit_count()
            index = self.zeros[level]+ones if selected else index-ones
            value = (value << 1) | selected
        return value

    def slots_at(self, seq):
        if not 0 <= seq <= self.count:
            raise ValueError("unknown original state row")
        if not seq:
            return 0
        lo, hi, value = 0, seq, 0
        for level in range(self.height):
            a, b = self._ones(level,lo), self._ones(level,hi)
            value <<= 1
            if b > a:
                lo, hi = self.zeros[level]+a, self.zeros[level]+b
                value |= 1
            else:
                lo, hi = lo-a, hi-b
        return value + 1

    def lookup(self, row):
        if not (1 <= row.seq <= self.count and 0 <= row.slot < row.slots <= self.slots):
            raise ValueError("row outside the wavelet history")
        layout = digit_layout(row.slots,self.profile)
        result = [[0]*(1 << bits) for _,bits in layout]
        current = (0,0,row.seq-1)
        for j in range(len(layout)-1,-1,-1):
            z,bits = layout[j]
            if current is None or current[1] == current[2] or z >= self.height:
                break
            parts = [current]
            for level in range(max(0,self.height-z-bits), self.height-z):
                children = []
                for prefix,lo,hi in parts:
                    a,b = self._ones(level,lo),self._ones(level,hi)
                    if lo-a < hi-b:
                        children.append((2*prefix,lo-a,hi-b))
                    if a < b:
                        children.append((2*prefix+1,self.zeros[level]+a,self.zeros[level]+b))
                parts = children
            own = row.slot >> z
            current = None
            for prefix,lo,hi in parts:
                if prefix == own:
                    current = (prefix,lo,hi)
                else:
                    result[j][digit(prefix,0,bits)] = self._global(hi-1,self.height-z,prefix)
        return result

    def stats(self):
        return dict(file_bytes=self.source.size, codec="wavelet", binary_heights=self.height,
                    indexed_streams=len(self.samples), samples=sum(i.size for i in self.samples.values()),
                    prefix_entries=sum(len(i.prefixes) for i in self.samples.values()),
                    preloaded_rank_counters=0 if self.rank_tables is None else 2*self.height*(self.blocks+1),
                    startup_reads=self.startup_reads, startup_bytes=self.startup_bytes,
                    query_reads=self.source.calls-self.startup_reads, query_bytes=self.source.bytes-self.startup_bytes,
                    block_cache=self._block.cache_info().currsize)

    def close(self):
        self._block.cache_clear()
        self.source.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
