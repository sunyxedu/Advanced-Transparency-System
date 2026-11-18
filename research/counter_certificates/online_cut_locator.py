"""Online latest-value discovery using word-sized child bitmaps on sampled versions."""

from bisect import bisect_right
from dataclasses import dataclass
from random import Random, SystemRandom

from packed_digit_runs import require
from word_trie_locator import WordTable


@dataclass
class Span:
    first: int
    last: int
    children: int = 0


class KeyVersions:
    def __init__(self, profile):
        self.p = profile
        self.versions, self.rows, self.directory = [], [], None

    def write(self, version, row):
        if self.versions and self.versions[-1] == version:
            self.rows[-1] = row
            return
        index = len(self.versions)
        self.versions.append(version)
        self.rows.append(row)
        if not index or index%self.p.depth:
            return
        if self.directory is None:
            self.directory = self.p.table()
        prefix = 0
        for level in range(self.p.depth+1):
            span = self.directory.get_or_add((level, prefix), Span(index, index))
            span.last = index
            if level < self.p.depth:
                digit = self.p.digit(version, level)
                span.children |= 1 << digit
                prefix = (prefix << self.p.digit_bits) | digit

    def start(self, version):
        if self.directory is None:
            return 0
        p = self.p
        lo, hi = 0, p.depth+1
        while lo+1 < hi:
            mid = (lo+hi)//2
            if self.directory.get((mid, p.prefix(version, mid))) is None:
                hi = mid
            else:
                lo = mid
        prefix = p.prefix(version, lo)
        span = self.directory.get((lo, prefix))
        if lo == p.depth:
            return span.last
        previous = span.children & ((1 << p.digit(version, lo))-1)
        if previous == 0:
            return span.first-p.depth
        child = (prefix << p.digit_bits) | (previous.bit_length()-1)
        return self.directory.get((lo+1, child)).last

    def find(self, version):
        first = self.start(version)
        end = min(first+self.p.depth, len(self.rows))
        after = bisect_right(self.versions, version, first, end)
        return None if after == first else self.rows[after-1]


class OnlineCuts:
    def __init__(self, address_bits, max_cuts, seed=None, collide=False):
        require(type(address_bits) is int and 1 <= address_bits <= 54 and type(max_cuts) is int and
                1 <= max_cuts <= 1 << address_bits, 'admitted raw and version horizons')
        self.address_bits, self.max_cuts, self.published = address_bits, max_cuts, 0
        self.word_bits = next(w for w in (8,16,32,64) if w >= address_bits+2)
        self.digit_bits = self.word_bits.bit_length()-1
        bits = max(1, (max_cuts-1).bit_length())
        self.depth = (bits+self.digit_bits-1)//self.digit_bits
        self.rng = SystemRandom() if seed is None else Random(seed)
        self.collide = collide
        self.keys, self.records = self.table(), []

    def table(self):
        return WordTable(self.word_bits, self.rng, self.collide)

    def prefix(self, version, levels):
        return version >> ((self.depth-levels)*self.digit_bits)

    def digit(self, version, level):
        return self.prefix(version, level+1) & ((1 << self.digit_bits)-1)

    def append(self, keys, payload):
        row = len(self.records)
        require(self.published < self.max_cuts and row < 1 << self.address_bits and
                type(keys) is tuple and type(payload) is bytes and
                all(type(k) is int and 0 <= k < 1 << self.address_bits for k in keys), 'admitted raw record')
        for key in keys:
            identity = self.address_bits, key
            versions = self.keys.get(identity)
            if versions is None:
                versions = self.keys.get_or_add(identity, KeyVersions(self))
            versions.write(self.published, row)
        self.records.append(payload)

    def publish(self):
        require(self.published < self.max_cuts, 'publication horizon')
        version = self.published
        self.published += 1
        return version

    def latest(self, key, version):
        require(type(key) is int and 0 <= key < 1 << self.address_bits and type(version) is int and
                0 <= version < self.published, 'published word-key lookup')
        versions = self.keys.get((self.address_bits, key))
        row = None if versions is None else versions.find(version)
        return None if row is None else (row, self.records[row])
