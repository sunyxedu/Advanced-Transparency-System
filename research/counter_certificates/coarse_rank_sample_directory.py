"""Monotone representatives over blocks of gamma samples for historical rank."""

from random import Random, SystemRandom

from coarse_rank_postings import Gaps, PrefixPositions
from word_trie_locator import WordTable


class IndexedGaps(Gaps):
    def __init__(self, width, stride, make_table):
        super().__init__(width, stride)
        self.make_table, self.directory = make_table, None
        self.representatives = 0

    def append(self, position):
        previous = len(self.samples)
        super().append(position)
        if len(self.samples) == previous or not previous or previous % self.width:
            return
        if self.directory is None:
            self.directory = self.make_table()
        parent_position = self.samples[previous][1]
        for depth in range(self.width+1):
            key = depth, parent_position >> (self.width-depth)
            span = self.directory.get_or_add(key, [previous, previous])
            span[1] = previous
        self.representatives += 1

    def sample_range(self, stop):
        if self.directory is None:
            return 0, len(self.samples)
        target = stop-1
        lo, hi = 0, self.width+1
        while lo+1 < hi:
            mid = (lo+hi)//2
            if self.directory.get((mid, target >> (self.width-mid))) is None:
                hi = mid
            else:
                lo = mid
        first, last = self.directory.get((lo, target >> (self.width-lo)))
        if lo == self.width:
            block = first
        elif target & (1 << (self.width-lo-1)):
            block = last
        else:
            block = first-self.width
        return block, min(block+self.width, len(self.samples))


class IndexedPositions(PrefixPositions):
    def __init__(self, width, digit_bits, stride, seed=None, collide=False):
        super().__init__(width, digit_bits, stride)
        self.word_bits = next(w for w in (8,16,32,64) if w >= width+2)
        self.rng = SystemRandom() if seed is None else Random(seed)
        self.collide = collide

    def make_table(self):
        return WordTable(self.word_bits, self.rng, self.collide)

    def make_edge(self):
        return IndexedGaps(self.width, self.stride, self.make_table)
