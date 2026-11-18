"""Predecessor among sorted page starts, including equal digits across pages."""

from bisect import bisect_right
from random import SystemRandom

from packed_digit_runs import require
from word_trie_locator import WordTable


class PageBounds:
    def __init__(self, data, per_page, rng=None, collide=False):
        require(data.size > 0 and per_page > 0, 'nonempty packed catalog')
        self.data, self.per_page, self.bits = data, per_page, data.p.bits
        self.starts = [data.at(i) for i in range(0, data.size, per_page)]
        self.directory = None
        if len(self.starts) <= self.bits:
            return
        word_bits = next(w for w in (8,16,32,64) if w >= self.bits+2)
        self.directory = WordTable(word_bits, SystemRandom() if rng is None else rng, collide)
        for page in range(self.bits, len(self.starts), self.bits):
            digit = self.starts[page]
            for depth in range(self.bits+1):
                span = self.directory.get_or_add((depth, digit >> (self.bits-depth)), [page, page])
                span[1] = page

    def first_sample(self, target):
        if self.directory is None:
            return 0
        lo, hi = 0, self.bits+1
        while lo+1 < hi:
            mid = (lo+hi)//2
            if self.directory.get((mid, target >> (self.bits-mid))) is None:
                hi = mid
            else:
                lo = mid
        first, last = self.directory.get((lo, target >> (self.bits-lo)))
        if lo == self.bits or target & (1 << (self.bits-lo-1)):
            return last
        return first-self.bits

    def after(self, target):
        """Number of catalog digits at most target."""
        require(type(target) is int and -1 <= target <= self.data.p.digit_mask, 'digit boundary')
        if target < self.starts[0]:
            return 0
        first = self.first_sample(target)
        last = min(first+self.bits, len(self.starts))
        page = bisect_right(self.starts, target, first, last)-1
        lo, hi = page*self.per_page, min((page+1)*self.per_page, self.data.size)
        while lo < hi:
            mid = (lo+hi)//2
            if self.data.at(mid) <= target:
                lo = mid+1
            else:
                hi = mid
        return lo

    def interval(self, digit):
        return self.after(digit-1), self.after(digit)
