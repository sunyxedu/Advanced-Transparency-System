"""Select and rank historical occurrence tuples without computing any Merkle hashes."""

from array import array
from bisect import bisect_left

class RankLevel:
    def __init__(self, values, bit):
        self.words = array('Q')
        self.prefix = array('Q', [0])
        low, high = [], []
        word = 0
        for i, item in enumerate(values):
            flag = (item >> bit) & 1
            (high if flag else low).append(item)
            word |= flag << (i & 63)
            if (i & 63) == 63 or i + 1 == len(values):
                self.words.append(word)
                self.prefix.append(self.prefix[-1] + word.bit_count())
                word = 0
        self.zero = len(low)
        self.next = low + high

    def ones(self, length):
        block, tail = divmod(length,64)
        used = (self.words[block] & ((1 << tail)-1)).bit_count() if tail else 0
        return self.prefix[block] + used


class HistoricalRanks:
    def __init__(self, terms):
        self.ordered = sorted(terms)
        if any(a == b for a,b in zip(self.ordered,self.ordered[1:])):
            raise ValueError("duplicate occurrence tuple")
        values = sorted(range(len(self.ordered)), key=lambda i:(self.ordered[i][1],i))
        self.positions = [self.ordered[i][1] for i in values]
        self.levels = []
        for bit in reversed(range(max(0,len(values)-1).bit_length())):
            level = RankLevel(values,bit)
            values = level.next
            del level.next
            self.levels.append(level)

    def select(self, source_end, rank):
        lo, hi = 0,bisect_left(self.positions,source_end)
        if not 0 <= rank < hi:
            raise ValueError("rank outside the historical source prefix")
        value = 0
        for level in self.levels:
            a,b = level.ones(lo),level.ones(hi)
            zeros = hi-lo-(b-a)
            value <<= 1
            if rank < zeros:
                lo,hi = lo-a,hi-b
            else:
                rank -= zeros
                value += 1
                lo,hi = level.zero+a,level.zero+b
        return self.ordered[value]

    def rank(self, source_end, key):
        threshold = bisect_left(self.ordered,key)
        lo,hi = 0,bisect_left(self.positions,source_end)
        if threshold == len(self.ordered):
            return hi
        count = 0
        for bit,level in zip(reversed(range(len(self.levels))),self.levels,strict=True):
            a,b = level.ones(lo),level.ones(hi)
            if (threshold >> bit) & 1:
                count += hi-lo-(b-a)
                lo,hi = level.zero+a,level.zero+b
            else:
                lo,hi = lo-a,hi-b
        return count

    def packed_rank_bytes(self):
        return sum((len(v.words)+len(v.prefix))*v.words.itemsize for v in self.levels)
