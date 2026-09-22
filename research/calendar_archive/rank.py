"""Append-only bits with absolute 512-bit and relative 64-bit rank headers.

This ordinary rank index is not a new succinct-data-structure construction.
The payload accounting assumes u64 words/absolute counts and u16 relatives.
"""


class RankBits:
    def __init__(self):
        self.words, self.absolute, self.relative = [], [], []
        self.length = self.ones = 0

    def append(self, value, bits):
        assert 0 <= bits <= 64 and 0 <= value < 1 << bits
        while bits:
            offset = self.length % 64
            if offset == 0:
                if len(self.words) % 8 == 0:
                    self.absolute.append(self.ones)
                relative = self.ones-self.absolute[-1]
                assert 0 <= relative <= 448
                self.relative.append(relative)
                self.words.append(0)
            take = min(bits,64-offset)
            fragment = value & ((1 << take)-1)
            self.words[-1] |= fragment << offset
            self.ones += fragment.bit_count()
            self.length += take
            value >>= take
            bits -= take

    def get(self, position):
        assert 0 <= position < self.length
        return self.words[position//64] >> (position%64) & 1

    def rank(self, position):
        assert 0 <= position <= self.length
        if position == self.length:
            return self.ones
        word, offset = divmod(position,64)
        return (self.absolute[word//8]+self.relative[word]
                +(self.words[word] & ((1 << offset)-1)).bit_count())

    def payload_bytes(self):
        return 8*len(self.words)+8*len(self.absolute)+2*len(self.relative)
