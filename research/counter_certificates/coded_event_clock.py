"""Locate fixed-layout historical hash incarnations from batched original slot updates using packed rank/select."""

from bisect import bisect_right
from struct import pack

from packed_digit_runs import require


class Bits:
    def __init__(self):
        self.n = self.ones = 0
        self.words, self.before = [], []

    def push(self, bit):
        offset = self.n % 64
        if not offset:
            self.words.append(0)
            self.before.append(self.ones)
        self.words[-1] |= int(bit) << offset
        self.n += 1
        self.ones += bit

    def rank(self, stop):
        if stop == self.n:
            return self.ones
        require(0 <= stop < self.n, "out-of-range routing rank")
        word, offset = divmod(stop, 64)
        return self.before[word] + (self.words[word] & ((1 << offset) - 1)).bit_count()

    def select(self, k, one):
        require(0 <= k < (self.ones if one else self.n - self.ones), "unavailable routed occurrence")
        a, b = 0, self.n
        while a < b:
            m = (a + b) // 2
            rank = self.rank(m + 1)
            if (rank if one else m + 1 - rank) > k:
                b = m
            else:
                a = m + 1
        return a

    def wire(self):
        return pack(">QQ", self.n, self.ones) + b"".join(pack(">QQ", w, r) for w, r in zip(self.words, self.before))


class Dates:
    def __init__(self, clock, site, private):
        self.clock, self.site, self.private = clock, site, private

    def __len__(self):
        c, v = self.clock, self.site
        if self.private and not c.eligible[v]:
            return 0
        return c.marks[v].ones + int(not self.private or c.initial[v] is None)

    def __getitem__(self, i):
        if not 0 <= i < len(self):
            raise IndexError(i)
        c, v = self.clock, self.site
        init = not self.private or c.initial[v] is None
        if init and not i:
            return 0
        local = c.marks[v].select(i - int(init), True)
        while v:
            parent = c.shape.parent[v]
            local = c.routes[parent].select(local, c.shape.kids[parent][1] == v)
            v = parent
        return bisect_right(c.ends, local)


class EventClock:
    """All changed sites of an affected proper subtree become/stay private after its first actual leaf change."""
    def __init__(self, source, batches):
        self.shape, self.horizon = source.shape, source.epoch
        self.initial, self.eligible, self.free_versions = [], [], {}
        n = len(self.shape.spans)
        self.marks = [Bits() for _ in range(n)]
        self.routes = [Bits() if k else None for k in self.shape.kids]
        self.ends = [0]
        self.last = [-1] * n
        for t, keys in enumerate(batches, 1):
            for i in keys:
                site = self.shape.leaf[i]
                while True:
                    self.marks[site].push(self.last[site] != t)
                    self.last[site] = t
                    if not site:
                        break
                    parent = self.shape.parent[site]
                    self.routes[parent].push(site == self.shape.kids[parent][1])
                    site = parent
            self.ends.append(self.marks[0].n)
        require(len(self.ends) == self.horizon + 1, "different issuance count")
        for v in range(n):
            self.eligible.append(v != 0 and self.shape.kids[v] is not None)
            values = source.values[v]
            if self.eligible[v]:
                self.initial.append(values[0] if values[0] in source.public else None)
                require(all(h not in source.public for h in values[1:]), "unexpected later public region")
            else:
                self.initial.append(values[0])
                self.free_versions[v] = tuple(values)
            require(self.marks[v].ones + 1 == len(values), "chronological state has an unreported change")
        self.births = tuple(Dates(self, v, True) for v in range(n))
        self.dates = tuple(Dates(self, v, False) for v in range(n))

    def version(self, site, t):
        require(0 <= t <= self.horizon, "unknown historical epoch")
        path = []
        v = site
        while v:
            parent = self.shape.parent[v]
            path.append((parent, v == self.shape.kids[parent][1]))
            v = parent
        end = self.ends[t]
        for parent, one in reversed(path):
            right = self.routes[parent].rank(end)
            end = right if one else end - right
        return self.marks[site].rank(end)

    def identify(self, site, t):
        which = self.version(site, t)
        if not self.eligible[site]:
            return None, self.free_versions[site][which]
        if not which and self.initial[site] is not None:
            return None, self.initial[site]
        return which - int(self.initial[site] is not None), None

    def pair_index(self, site, t):
        private = [v for v in self.shape.kids[site] if self.eligible[v]]
        if not private:
            return -1
        if len(private) == 1:
            rank, _ = self.identify(private[0], t)
            return -1 if rank is None else rank
        return self.version(site, t) - int(all(self.initial[v] is not None for v in private))

    def wire(self):
        """Raw epoch endpoints and site-order routing/rank data; primitive words and public defaults remain separate."""
        flags = bytes(int(v is not None) for v in self.initial)
        return (pack(">QQ", self.horizon, len(self.marks)) + b"".join(pack(">Q", n) for n in self.ends) + flags
                + b"".join(bits.wire() for bits in self.marks)
                + b"".join(bits.wire() for bits in self.routes if bits is not None))
