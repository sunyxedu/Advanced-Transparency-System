"""Address selected native posting digests across all historical prefix counts of every key."""

from hashlib import sha256
from functools import lru_cache
import os
from pathlib import Path
from struct import Struct
from tempfile import NamedTemporaryFile

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address, suffix_address
from vindex_dated_storage import Source
from vindex_external_audit import U64


MAGIC = b"RdPost01"
HEADER = Struct(">8s32sQQB")


def origin(folder):
    digest = sha256(MAGIC)
    for name in ("data-index", "authority"):
        with (folder/name).open("rb") as source:
            digest.update(os.fstat(source.fileno()).st_size.to_bytes(8, "big"))
            for block in iter(lambda: source.read(65536), b""):
                digest.update(block)
    return digest.digest()


def address(total, base, start, width):
    end = start + width
    if width & (width - 1):
        level = suffix_address(end, start, width)
        return (level + 2) * total + base + end - 1
    return 2 * base + perfect_address(end, width.bit_length() - 1)


def write(folder, common, selected):
    """Write from the original immutable reader. A slot is numbered from one."""
    folder = Path(folder)
    total = len(common.positions)
    locations = []
    for slot, start, width in selected:
        require(1 <= slot <= common.names and start >= 0 and width > 0, "invalid historical posting address")
        base = common.meta.number("position_starts", slot)
        end = common.meta.number("position_starts", slot + 1)
        require(start + width <= end - base, "posting address exceeds its registered name")
        locations.append((address(total, base, start, width), slot, start, width))
    locations.sort()
    byte_width = max(1, (((2 + total.bit_length()) * total).bit_length() + 7) // 8)
    ident = origin(folder)
    with NamedTemporaryFile(dir=folder, delete=False) as output:
        scratch = Path(output.name)
        try:
            output.write(HEADER.pack(MAGIC, ident, total, len(locations), byte_width))
            previous = -1
            for position, _, _, _ in locations:
                require(position > previous, "duplicate physical posting address")
                output.write(position.to_bytes(byte_width, "big"))
                previous = position
            for _, slot, start, width in locations:
                output.write(common.post_root(slot, start, width))
            output.flush()
            os.fsync(output.fileno())
            os.replace(scratch, folder/"post-select")
        finally:
            scratch.unlink(missing_ok=True)


class Store:
    def __init__(self, folder, common, *, mapped, meter):
        self.common = common
        self.file = Source(folder/"post-select", mapped=mapped, meter=meter)
        try:
            tag, ident, self.total, count, stride = HEADER.unpack(self.file.take(0, HEADER.size))
            limit = (2 + self.total.bit_length()) * self.total
            require(tag == MAGIC and ident == origin(folder) and self.total == len(common.positions)
                    and 0 < stride <= 16 and count <= limit and self.file.size == HEADER.size + (32 + stride) * count,
                    "unrelated, incomplete or inconsistent posting archive")
            ids = self.file.take(HEADER.size, count * stride)
            self.words = {}
            previous = -1
            self.begin = HEADER.size + count * stride
            for i in range(count):
                key = int.from_bytes(ids[stride*i:stride*(i+1)], "big")
                require(previous < key < limit, "invalid or duplicate stored posting address")
                self.words[key] = i
                previous = key
            self.bounds = lru_cache(maxsize=256)(self._bounds)
        except BaseException:
            self.file.close()
            raise

    def close(self):
        self.bounds.cache_clear()
        self.file.close()

    def _bounds(self, slot):
        require(1 <= slot <= self.common.names, "unknown posting slot")
        return (self.common.meta.number("position_starts", slot), self.common.meta.number("position_starts", slot+1))

    def root(self, slot, start, width):
        base, end = self.bounds(slot)
        require(start >= 0 and width > 0 and start+width <= end-base, "posting root outside its registered sequence")
        address(self.total, base, start, width)
        first_byte, _, _, bits, *_ = self.common.meta.tables["positions"]
        mask = (1 << bits) - 1
        limit = start+width
        first = stop = packed = 0
        def read(a, w):
            nonlocal first, stop, packed
            last = a+w-1
            # RFC children inherit alignment. The rank of a nonperfect
            # right suffix in its own endpoint is popcount(w)-2.
            key = (w.bit_count()*self.total+base+last if w & (w-1) else
                   2*(base+last)-last.bit_count()+w.bit_length()-1)
            saved = self.words.get(key)
            if saved is not None:
                return self.file.take(self.begin + 32 * saved, 32)
            if w == 1:
                # DFS visits uncached ranks in order. Decode a bounded slice
                # of the original packed stream on the first actual leaf read.
                if not first <= a < stop:
                    first, stop = a, min(limit,a+32)
                    byte, shift = divmod((base+first)*bits, 8)
                    size = (shift + (stop-first)*bits + 7)//8
                    data = self.common.meta.take(first_byte+byte, size)
                    packed = int.from_bytes(data,"little") >> shift
                ordinal = (packed >> ((a-first)*bits)) & mask
                return TreeHash.leaf(U64.pack(ordinal))
            split = 1 << ((w-1).bit_length()-1)
            return TreeHash.join(read(a, split), read(a + split, w - split))
        return read(start, width)
