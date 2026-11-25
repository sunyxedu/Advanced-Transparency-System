"""Seekable compressed ordinal lists for backward radix historical openings."""

from dataclasses import dataclass
from functools import lru_cache
import mmap
import os
from pathlib import Path
from struct import Struct
import tempfile

from backward_radix_nav import Geometry, Queries
from backward_radix_nav_posts import Block, Samples


HEADER = Struct(">8sBBBQQB")
MAGIC = b"BRNAV001"
DIRECT_MAGIC = b"BRDIR001"
BATCH_MAGIC = b"SpClk001"
IDENTITY, PACKED, ELIAS_FANO = range(3)


def bytes_for(value):
    return max(1, (value.bit_length() + 7) // 8)


def integer(value, width):
    return value.to_bytes(width, "little")


def packed_size(count, bits):
    return (count * bits + 7) // 8


def suffix_values(post):
    for block in post.blocks:
        high, low = block.high, block.low
        mask = (1 << block.bits) - 1
        for i in range(post.cap):
            first = high & -high
            top = first.bit_length() - 1 - i
            yield block.base + i + (top << block.bits) + (low & mask)
            high ^= first
            low >>= block.bits
    yield from post.tail


def raw_bits(post, count):
    first = post.select(post.identity + 1)
    last = post.tail[-1] if post.tail else post.maxima[-1]
    return first - 1, (last - first - count + 1).bit_length()


def packed_values(values, bits):
    out = bytearray()
    if not bits:
        return out
    accumulator = available = 0
    for value in values:
        accumulator |= value << available
        available += bits
        while available >= 8:
            out.append(accumulator & 255)
            accumulator >>= 8
            available -= 8
    if available:
        out.append(accumulator)
    return out


def block_size(block, cap, addr):
    return addr + 2 + bytes_for(block.high) + packed_size(cap, block.bits)


@dataclass(frozen=True, slots=True)
class Plan:
    mode: int
    size: int
    parameter: int = 0


def plan(post, addr):
    count = len(post) - post.identity
    if count == 0:
        return Plan(IDENTITY, 1 + addr)
    _, bits = raw_bits(post, count)
    raw = Plan(PACKED, 2 + 3 * addr + packed_size(count, bits), bits)
    if not post.blocks or post.cap == 1:
        return raw
    data = sum(block_size(block, post.cap, addr) for block in post.blocks)
    offset_width = bytes_for(data)
    size = (2 + 2 * addr + (len(post.blocks) + 1) * offset_width +
            data + len(post.tail) * addr)
    return Plan(ELIAS_FANO, size, offset_width) if size < raw.size else raw


def encode(post, codec, addr):
    result = bytearray([codec.mode])
    result.extend(integer(post.identity, addr))
    if codec.mode == IDENTITY:
        return result
    count = len(post) - post.identity
    result.extend(integer(count, addr))
    if codec.mode == PACKED:
        base, bits = raw_bits(post, count)
        result.append(bits)
        result.extend(integer(base, addr))
        result.extend(packed_values((v - base - i for i, v in enumerate(suffix_values(post), 1)), bits))
        return result
    offset_width = codec.parameter
    result.append(offset_width)
    offsets = bytearray(integer(0, offset_width))
    blocks = bytearray()
    for maximum, block in zip(post.maxima, post.blocks, strict=True):
        high_bytes = bytes_for(block.high)
        blocks.extend(integer(maximum, addr))
        blocks.extend((block.bits, high_bytes))
        blocks.extend(integer(block.high, high_bytes))
        blocks.extend(integer(block.low, packed_size(post.cap, block.bits)))
        offsets.extend(integer(len(blocks), offset_width))
    result.extend(offsets)
    result.extend(blocks)
    for value in post.tail:
        result.extend(integer(value, addr))
    return result


def writer_lists(nav):
    for z in range(nav.height):
        for upper in nav.geometry.edges[z]:
            yield from nav.lists[z, upper]


def write(nav, path, *, format="auto", batch_clock=False):
    from backward_radix_nav_wavelet import eligible, estimate, write as write_wavelet
    if format not in ("auto", "postings", "wavelet"):
        raise ValueError("unknown navigation export format")
    if batch_clock and (format != "postings" or nav.geometry.absolute):
        raise ValueError("batch-prefix clocks require relative posting lists")
    path = Path(path)
    addr = bytes_for(nav.count)
    size = count = 0
    for post in writer_lists(nav):
        size += plan(post, addr).size
        count += 1
    width = bytes_for(size)
    use_wavelet = format == "wavelet" or (
        format == "auto" and not nav.geometry.absolute and eligible(nav) and
        estimate(nav) < HEADER.size + (count + 1) * width + size)
    if use_wavelet:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
            name = temp.name
        try:
            report = write_wavelet(nav, name)
            os.replace(name,path)
            return report
        finally:
            if os.path.exists(name):
                os.unlink(name)
    directory = bytearray(integer(0, width))
    modes = [0, 0, 0]
    payload = 0
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        name = file.name
        try:
            magic = BATCH_MAGIC if batch_clock else DIRECT_MAGIC if nav.geometry.absolute else MAGIC
            file.write(HEADER.pack(magic, nav.geometry.profile, nav.geometry.exponent,
                                   nav.geometry.width, nav.count, nav.slots, width))
            file.seek(HEADER.size + (count + 1) * width)
            for post in writer_lists(nav):
                codec = plan(post, addr)
                record = encode(post, codec, addr)
                if len(record) != codec.size:
                    raise ValueError("encoded navigation list has unexpected length")
                file.write(record)
                payload += len(record)
                directory.extend(integer(payload, width))
                modes[codec.mode] += 1
            file.seek(HEADER.size)
            file.write(directory)
            file.flush()
            os.replace(name, path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
    return dict(file_bytes=HEADER.size + len(directory) + payload, codec="absolute" if nav.geometry.absolute else "routed", header_bytes=HEADER.size,
                offset_bytes=len(directory), payload_bytes=payload, lists=count,
                identity_lists=modes[0], packed_lists=modes[1], ef_lists=modes[2])


class Source:
    def __init__(self, path, access):
        if access not in {"mmap", "pread"}:
            raise ValueError("unknown navigation reader")
        self.file = open(path, "rb")
        self.size = os.fstat(self.file.fileno()).st_size
        self.map = None
        if not self.size:
            self.file.close()
            raise ValueError("truncated navigation header")
        if access == "mmap":
            self.map = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ)
        self.calls = self.bytes = 0

    def read(self, at, size):
        if at < 0 or size < 0 or at + size > self.size:
            raise ValueError("navigation read outside file")
        self.calls += 1
        self.bytes += size
        data = self.map[at:at + size] if self.map is not None else os.pread(self.file.fileno(), size, at)
        if len(data) != size:
            raise ValueError("short read in an immutable navigation file")
        return data

    def number(self, at, size):
        return int.from_bytes(self.read(at, size), "little")

    def close(self):
        if self.map is not None:
            self.map.close()
        self.file.close()


class DiskPosting:
    __slots__ = ("source", "at", "end", "cap", "addr", "width", "mode", "identity", "count",
                 "base", "bits", "offset_width", "offsets", "data", "tail", "full", "samples")

    def __init__(self, source, at, end, cap, addr, width, samples):
        self.source, self.at, self.end = source, at, end
        self.cap, self.addr, self.width, self.samples = cap, addr, width, samples
        self.mode = source.number(at, 1)
        self.identity = source.number(at + 1, addr)
        self.count = self.full = 0
        if self.mode == IDENTITY:
            if end != at + 1 + addr:
                raise ValueError("malformed identity posting")
            return
        self.count = source.number(at + 1 + addr, addr)
        self.full = self.count // cap
        param = at + 1 + 2 * addr
        if self.mode == PACKED:
            self.bits = source.number(param, 1)
            self.base = source.number(param + 1, addr)
            self.data = param + 1 + addr
            if self.bits > width or self.data + packed_size(self.count, self.bits) != end:
                raise ValueError("invalid packed posting")
        elif self.mode == ELIAS_FANO:
            self.offset_width = source.number(param, 1)
            if not 1 <= self.offset_width <= 8 or not self.full:
                raise ValueError("invalid Elias-Fano directory")
            self.offsets = param + 1
            self.data = self.offsets + (self.full + 1) * self.offset_width
            self.tail = self.data + self._offset(self.full)
            if self.tail + (self.count % cap) * addr != end or self._offset(0):
                raise ValueError("invalid Elias-Fano posting bounds")
        else:
            raise ValueError("unknown navigation posting codec")

    def _offset(self, i):
        return self.source.number(self.offsets + i * self.offset_width, self.offset_width)

    def _block(self, group):
        begin = self.data + self._offset(group)
        end = self.data + self._offset(group + 1)
        if not self.data <= begin < end <= self.tail:
            raise ValueError("invalid navigation block")
        blob = self.source.read(begin, end - begin)
        maximum = int.from_bytes(blob[:self.addr], "little")
        bits, high_bytes = blob[self.addr:self.addr + 2]
        start = self.addr + 2
        if (bits > self.width or not 1 <= high_bytes <= (3 * self.cap + 7) // 8 or
                len(blob) != start + high_bytes + packed_size(self.cap, bits)):
            raise ValueError("malformed compressed block")
        high = int.from_bytes(blob[start:start + high_bytes], "little")
        low = int.from_bytes(blob[start + high_bytes:], "little")
        if high.bit_count() != self.cap:
            raise ValueError("incorrect upper unary vector")
        relative = Block(0, bits, high, low)
        return Block(maximum - relative.last(self.cap), bits, high, low)

    def _packed(self, i):
        value = self.base + i + 1
        if not self.bits:
            return value
        offset, shift = divmod(i * self.bits, 8)
        word = self.source.number(self.data + offset, (shift + self.bits + 7) // 8)
        return value + ((word >> shift) & ((1 << self.bits) - 1))

    def maximum(self, group):
        if self.mode == PACKED:
            return self._packed((group + 1) * self.cap - 1)
        return self.source.number(self.data + self._offset(group), self.addr)

    def select(self, rank):
        if rank <= self.identity:
            return rank
        i = rank - self.identity - 1
        if not 0 <= i < self.count:
            raise ValueError("historical select out of range")
        if self.mode == PACKED:
            return self._packed(i)
        group, index = divmod(i, self.cap)
        if group == self.full:
            return self.source.number(self.tail + index * self.addr, self.addr)
        return self._block(group).select(index)

    def rank(self, value):
        if value <= self.identity or self.mode == IDENTITY:
            return min(value, self.identity)
        left, right = 0, self.full
        if self.samples is not None:
            left = self.samples.rank(value) * self.width
            right = min(right, left + self.width)
        while left < right:
            mid = (left + right) // 2
            if self.maximum(mid) <= value:
                left = mid + 1
            else:
                right = mid
        group = left
        total = self.identity + group * self.cap
        block = self._block(group) if self.mode == ELIAS_FANO and group < self.full else None
        left = 0
        right = self.cap if group < self.full else self.count % self.cap
        while left < right:
            mid = (left + right) // 2
            exact = block.select(mid) if block is not None else self.select(total + mid + 1)
            if exact <= value:
                left = mid + 1
            else:
                right = mid
        return total + left


class FrozenNavigation(Queries):
    @classmethod
    def open(cls, path, *, indexed=True, access="mmap", cache_lists=256):
        from backward_radix_nav_wavelet import MAGIC as WAVELET_MAGIC, WaveletNavigation
        source = Source(path, access)
        try:
            if source.read(0,8) == WAVELET_MAGIC:
                return WaveletNavigation(source,indexed,cache_lists)
            return cls(source, indexed, cache_lists)
        except BaseException:
            source.close()
            raise

    def __init__(self, source, indexed, cache_lists, *, batch_clock=False):
        self.source = source
        magic, profile, exponent, w, self.count, self.slots, self.offset_width = HEADER.unpack(source.read(0, HEADER.size))
        valid_magic = (BATCH_MAGIC,) if batch_clock else (MAGIC, DIRECT_MAGIC)
        if (magic not in valid_magic or (not batch_clock and self.slots > self.count) or not 1 <= self.offset_width <= 8 or
                not 2 <= w <= 64 or self.count >= 1 << w or self.slots >= 1 << w):
            raise ValueError("invalid navigation header")
        self.geometry = Geometry(profile, exponent, w, magic == DIRECT_MAGIC)
        self.height = max(0, self.slots - 1).bit_length()
        self.addr = bytes_for(self.count)
        self.sections = {}
        self.list_count = 0
        for z in range(self.height):
            size = ((self.slots - 1) >> z) + 1
            for upper in self.geometry.edges[z]:
                self.sections[z, upper] = self.list_count
                self.list_count += size
        self.data = HEADER.size + self.offset_width * (self.list_count + 1)
        if self._offset(0) or self.data + self._offset(self.list_count) != source.size:
            raise ValueError("invalid navigation file length")
        self.samples = {}
        self._cached = lru_cache(maxsize=cache_lists)(self._load)
        if indexed:
            for z in range(self.height):
                count = ((self.slots - 1) >> z) + 1
                for upper in self.geometry.edges[z]:
                    first = self.sections[z, upper]
                    for number in range(first, first + count):
                        post = self._load(number, z)
                        if post.full >= w:
                            index = Samples(w)
                            for group in range(w - 1, post.full, w):
                                index.append(post.maximum(group))
                            self.samples[number] = index
        self.startup_reads, self.startup_bytes = source.calls, source.bytes

    def _offset(self, number):
        return self.source.number(HEADER.size + number * self.offset_width, self.offset_width)

    def _load(self, number, z):
        first, last = self.data + self._offset(number), self.data + self._offset(number + 1)
        if not self.data <= first < last <= self.source.size:
            raise ValueError("bad posting offsets")
        return DiskPosting(self.source, first, last, self.geometry.cap(z), self.addr,
                           self.geometry.width, self.samples.get(number))

    def _posting(self, z, upper, group):
        return self._cached(self.sections[z, upper] + group, z)

    def stats(self):
        return dict(file_bytes=self.source.size, lists=self.list_count, indexed_lists=len(self.samples),
                    samples=sum(index.size for index in self.samples.values()),
                    prefix_entries=sum(len(index.prefixes) for index in self.samples.values()),
                    startup_reads=self.startup_reads, startup_bytes=self.startup_bytes,
                    query_reads=self.source.calls - self.startup_reads,
                    query_bytes=self.source.bytes - self.startup_bytes, descriptor_cache=self._cached.cache_info().currsize)

    def close(self):
        self._cached.cache_clear()
        self.source.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
