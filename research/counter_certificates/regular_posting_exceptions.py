"""Augment the original regular-grain posting file with individually addressed native exceptions."""

from bisect import bisect_right
from functools import lru_cache
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from backward_radix_store import _Numbers, _rank
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from selected_posting_store import HEADER, address, origin
from vindex_dated_storage import Source
from vindex_external_audit import U64


MAGIC = b'RdPostEx'
FILENAME = 'post-extra'


def entry_width(total):
    return max(1, (((2 + total.bit_length()) * total).bit_length() + 7) // 8)


def extra_size(total, count):
    return HEADER.size + (32 + entry_width(total)) * count if count else 0


def write(folder, common, labels):
    folder = Path(folder)
    locations = []
    total = len(common.positions)
    for slot, start, width in labels:
        require(1 <= slot <= common.names and start >= 0 and width > 0, 'invalid regular posting exception')
        require(width & (width - 1) or width < common.grain, 'exception duplicates a regular native word')
        base = common.meta.number('position_starts', slot)
        require(start + width <= common.meta.number('position_starts', slot + 1) - base, 'posting exception past name')
        locations.append((address(total, base, start, width), slot, start, width))
    path = folder / FILENAME
    if not locations:
        path.unlink(missing_ok=True)
        return 0

    locations.sort()
    size = entry_width(total)
    with NamedTemporaryFile(dir=folder, delete=False) as out:
        scratch = Path(out.name)
        try:
            out.write(HEADER.pack(MAGIC, origin(folder), total, len(locations), size))
            previous = -1
            for key, _, _, _ in locations:
                require(key > previous, 'duplicate regular posting exception')
                out.write(key.to_bytes(size, 'big'))
                previous = key
            for _, slot, start, width in locations:
                out.write(common.post_root(slot, start, width))
            out.flush()
            os.fsync(out.fileno())
            os.replace(scratch, path)
        finally:
            scratch.unlink(missing_ok=True)
    return path.stat().st_size


class Store:
    @classmethod
    def baseline(cls, common):
        """Read a stock regular file with the identical recursive and packed-ordinal kernel."""
        require('post-perfect' in common.files and not hasattr(common, 'post_backend'),
                'the matched kernel control needs an unmodified regular archive')
        self = cls.__new__(cls)
        self.common = common
        self.file = None
        self.total = len(common.positions)
        self.begin = 0
        self.words = {}
        self.bounds = lru_cache(maxsize=256)(self._bounds)
        return self

    def __init__(self, folder, common, *, mapped, meter):
        self.common = common
        self.file = Source(folder / FILENAME, mapped=mapped, meter=meter)
        try:
            tag, identity, total, count, size = HEADER.unpack(self.file.take(0, HEADER.size))
            limit = (2 + total.bit_length()) * total
            require(tag == MAGIC and identity == origin(folder) and total == len(common.positions)
                    and 0 < count <= limit and size == entry_width(total) and self.file.size == extra_size(total, count),
                    'unrelated or incomplete regular posting exceptions')
            self.total = total
            ids = self.file.take(HEADER.size, count * size)
            self.begin = HEADER.size + len(ids)
            self.words = {}
            previous = -1
            for i in range(count):
                key = int.from_bytes(ids[size*i:size*(i+1)], 'big')
                require(previous < key < limit, 'noncanonical regular posting exception')
                self.words[key] = i
                previous = key
            self.bounds = lru_cache(maxsize=256)(self._bounds)
        except BaseException:
            self.file.close()
            raise

    def _bounds(self, slot):
        require(1 <= slot <= self.common.names, 'unknown native posting slot')
        return (self.common.meta.number('position_starts', slot), self.common.meta.number('position_starts', slot + 1),
                self.common.meta.number('perfect_starts', slot))

    def exception_slots(self):
        """Recover nonempty owning slots from the stored word IDs and existing cumulative lengths."""
        starts = _Numbers(self.common.meta, 'position_starts')
        total = self.total
        # For a perfect subtree ending at e, h <= popcount(e-1), so floor(ID/2)
        # is a position in its own slot. A ragged ID instead embeds its end mod total.
        return frozenset(bisect_right(starts, key // 2 if key < 2 * total else key % total) - 1
                         for key in self.words)

    def enable_slot_routing(self, slots=None):
        """Opt in to stock recursion outside these slots, preserving one shared per-request LRU."""
        actual = self.exception_slots()
        active = actual if slots is None else frozenset(slots)
        require(actual <= active and all(type(s) is int and 1 <= s <= self.common.names for s in active),
                'routed slots must cover every stored exception and name valid posting slots')
        original = self.common._post_root
        augmented = self.root

        def lookup(slot, start, width):
            return (augmented if slot in active else original)(slot, start, width)

        self.common.post_root.cache_clear()
        self.common.post_root = lru_cache(maxsize=256)(lookup)
        return active

    def close(self):
        self.bounds.cache_clear()
        if self.file is not None:
            self.file.close()

    def root(self, slot, start, width):
        base, end, hash_base = self.bounds(slot)
        require(start >= 0 and width > 0 and start + width <= end - base, 'posting query outside registered sequence')
        address(self.total, base, start, width)
        grain = self.common.grain
        first_byte, _, _, bits = self.common.meta.tables['positions']
        first = past = packed = 0
        limit = start + width

        def read(a, w):
            nonlocal first, past, packed
            last = a + w - 1
            if not w & (w - 1) and w >= grain:
                index = hash_base + _rank((last + 1) // grain, w // grain)
                return self.common.files['post-perfect'].take(32 * index, 32)
            key = (w.bit_count()*self.total + base + last if w & (w-1) else
                   2*(base + last) - last.bit_count() + w.bit_length()-1)
            saved = self.words.get(key)
            if saved is not None:
                return self.file.take(self.begin + 32 * saved, 32)
            if w == 1:
                if not first <= a < past:
                    first, past = a, min(limit, a + 32)
                    byte, shift = divmod((base + first) * bits, 8)
                    size = (shift + (past - first) * bits + 7) // 8
                    packed = int.from_bytes(self.common.meta.take(first_byte + byte, size), 'little') >> shift
                ordinal = (packed >> ((a - first) * bits)) & ((1 << bits) - 1)
                return TreeHash.leaf(U64.pack(ordinal))
            left = 1 << ((w - 1).bit_length() - 1)
            return TreeHash.join(read(a, left), read(a + left, w - left))

        return read(start, width)
