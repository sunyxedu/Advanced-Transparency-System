"""Honest historical value discovery over monotone, normalized word-key postings."""

from random import Random, SystemRandom

from coarse_rank_sample_directory import IndexedGaps
from packed_digit_runs import require
from word_trie_locator import WordTable


class HistoricalLocator:
    def __init__(self, width, seed=None, collide=False):
        require(type(width) is int and 1 <= width <= 54, 'finite address width')
        self.width = width
        self.word_bits = next(w for w in (8,16,32,64) if w >= width+2)
        self.rng = SystemRandom() if seed is None else Random(seed)
        self.collide = collide
        self.keys = self.table()
        self.records = []

    def table(self):
        return WordTable(self.word_bits, self.rng, self.collide)

    def check_key(self, key):
        require(type(key) is int and 0 <= key < 1 << self.width, 'normalized word key')

    def append(self, keys, payload):
        position = len(self.records)
        require(type(keys) is tuple and type(payload) is bytes and position < 1 << self.width,
                'admitted projection')
        for key in keys:
            self.check_key(key)
        for key in keys:
            handle = self.width, key
            posting = self.keys.get(handle)
            if posting is None:
                posting = self.keys.get_or_add(handle, IndexedGaps(self.width, 1, self.table))
            if posting.last != position:
                posting.append(position)
        self.records.append(payload)

    def latest(self, key, cut):
        self.check_key(key)
        require(type(cut) is int and 0 <= cut <= len(self.records), 'historical cutoff')
        posting = self.keys.get((self.width, key))
        rank = posting.rank(cut) if posting is not None else 0
        if not rank:
            return None
        position = posting.select(rank-1)
        return position, self.records[position]

    def history(self, key, lo, hi):
        self.check_key(key)
        require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= len(self.records),
                'historical range')
        posting = self.keys.get((self.width, key))
        if posting is None:
            return []
        positions = (posting.select(i) for i in range(posting.rank(lo), posting.rank(hi)))
        return [(i, self.records[i]) for i in positions]
