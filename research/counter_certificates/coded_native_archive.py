"""Coded sibling values for ordinary historical Merkle proofs on a fixed ordered binary layout."""

from bisect import bisect_right
from dataclasses import dataclass
from functools import cache
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size


def xor(a, b):
    require(len(a) == len(b) == 32, "invalid digest width")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(32, "big")


class Shape:
    def __init__(self, width, split=split_size):
        require(type(width) is int and width > 0, "empty fixed directory")
        self.spans, self.kids, self.leaf, self.parent = [], [], [], []
        def create(a, n, parent):
            site = len(self.spans)
            self.spans.append((a, a + n))
            self.parent.append(parent)
            self.kids.append(None)
            if n == 1:
                self.leaf.append(site)
            else:
                m = split(n)
                require(0 < m < n, "empty directory child")
                self.kids[site] = create(a, m, site), create(a + m, n - m, site)
            return site
        create(0, width, None)

    def path(self, slot):
        require(type(slot) is int and 0 <= slot < len(self.leaf), "unknown historical slot")
        child = self.leaf[slot]
        while child:
            parent = self.parent[child]
            left, right = self.kids[parent]
            yield parent, child, right if child == left else left
            child = parent


class Input:
    """Ordinary source publisher with its full true-value archive for reference and independent verification."""

    def __init__(self, initial, *, shape=None, combine=TreeHash.join, public=()):
        self.shape = shape or Shape(len(initial))
        require(len(initial) == len(self.shape.leaf), "wrong initial data")
        self.combine, self.public, self.epoch = combine, set(public), 0
        count = len(self.shape.spans)
        self.dates = [[] for _ in range(count)]
        self.values = [[] for _ in range(count)]
        self.seen = [set() for _ in range(count)]
        self.changed = tuple(reversed(range(count)))
        self.owners = {}
        for site in reversed(range(count)):
            kids = self.shape.kids[site]
            h = initial[self.shape.spans[site][0]] if kids is None else combine(*(self.values[k][-1] for k in kids))
            self._put(site, h)

    def _put(self, site, h):
        require(type(h) is bytes and len(h) == 32 and h not in self.seen[site], "reused local native incarnation")
        if site and self.shape.kids[site] and h not in self.public:
            require(h not in self.owners, "nonpublic digest shared across spatial positions")
            self.owners[h] = site
        self.dates[site].append(self.epoch)
        self.values[site].append(h)
        self.seen[site].add(h)

    def append(self, updates):
        self.epoch += 1
        affected = set()
        for slot, h in updates.items():
            require(type(slot) is int and 0 <= slot < len(self.shape.leaf), "unknown update")
            leaf = self.shape.leaf[slot]
            if self.values[leaf][-1] == h:
                continue
            self._put(leaf, h)
            site = self.shape.parent[leaf]
            while site is not None and site not in affected:
                affected.add(site)
                site = self.shape.parent[site]
        for site in sorted(affected, reverse=True):
            self._put(site, self.combine(*(self.values[k][-1] for k in self.shape.kids[site])))
        self.changed = tuple(affected)
        return self.values[0][-1]

    def at(self, site, t):
        return self.values[site][bisect_right(self.dates[site], t) - 1]

    def ordinary(self, slot, t):
        return tuple(self.at(v, t) for _, _, v in self.shape.path(slot))


@dataclass(frozen=True)
class Clock:
    """Contains coordinates, genuine primitive/public values and heads. It excludes all private interior digests."""
    shape: Shape
    dates: tuple
    public: dict
    ranks: tuple
    births: tuple
    horizon: int

    @classmethod
    def freeze(cls, source):
        public, ranks, births = {}, [], []
        for site, values in enumerate(source.values):
            ids, starts = [], []
            for j, value in enumerate(values):
                if site == 0 or source.shape.kids[site] is None or value in source.public:
                    require(not starts, "a private incarnation returned to the public class")
                    ids.append(None)
                    public[site, j] = value
                else:
                    ids.append(len(starts))
                    starts.append(source.dates[site][j])
            ranks.append(tuple(ids))
            births.append(tuple(starts))
        return cls(source.shape, tuple(map(tuple, source.dates)), public, tuple(ranks), tuple(births), source.epoch)

    def identify(self, site, t):
        require(type(t) is int and 0 <= t <= self.horizon, "unknown native snapshot")
        j = bisect_right(self.dates[site], t) - 1
        rank = self.ranks[site][j]
        return rank, self.public.get((site, j))


class LivePairs:
    """Consume the ordinary publisher's current affected native nodes as each release occurs."""
    def __init__(self):
        self.previous, self.changes, self.words = {}, {}, {}
        self.seeds = 0

    def update(self, source):
        for parent in source.changed:
            sites = source.shape.kids[parent]
            if sites is None:
                continue
            values = [source.values[v][-1] for v in sites]
            private = tuple(None if source.shape.kids[v] is None or h in source.public else source.dates[v][-1]
                            for v, h in zip(sites, values, strict=True))
            before = self.previous.get(parent, (None, None))
            if private == before:
                continue
            a, b = private
            require(a is not None or b is not None, "return to an all-public parent state")
            val = xor(*values) if a is not None and b is not None else values[int(a is None)]
            self.seeds += a is not None and b is not None and a != before[0] and b != before[1]
            self.previous[parent] = private
            self.words.setdefault(parent, []).append(val)
            self.changes.setdefault(parent, []).append(source.epoch)


class LiveRankPairs:
    """Retain an unmatched side literally and convert it in place when the other side's same ordinal arrives."""
    def __init__(self):
        self.words, self.counts = {}, {}

    def update(self, source):
        for parent in source.changed:
            kids = source.shape.kids[parent]
            if kids is None:
                continue
            counts = self.counts.setdefault(parent, [0, 0])
            words = self.words.setdefault(parent, [])
            for side, child in enumerate(kids):
                if (source.shape.kids[child] is None or source.dates[child][-1] != source.epoch
                        or source.values[child][-1] in source.public):
                    continue
                rank = counts[side]
                value = source.values[child][-1]
                if rank < counts[1 - side]:
                    words[rank] = xor(words[rank], value)
                else:
                    require(rank == len(words), "unbound sibling ordinal")
                    words.append(value)
                counts[side] += 1


class Archive:
    def __init__(self, source, *, cross_time=False):
        self.clock = Clock.freeze(source)
        self.combine, self.cross_time = source.combine, cross_time
        self.data, self.changes, self.seed_count = {}, {}, 0
        for parent, kids in enumerate(source.shape.kids):
            if kids is None:
                continue
            left, right = kids
            words, timeline = [], []
            if cross_time:
                l, r = (self.clock.births[v] for v in kids)
                for i in range(max(len(l), len(r))):
                    a = source.at(left, l[i]) if i < len(l) else None
                    b = source.at(right, r[i]) if i < len(r) else None
                    words.append(xor(a, b) if a is not None and b is not None else a if a is not None else b)
                self.seed_count += min(len(l), len(r))
            else:
                previous = (None, None)
                for t in source.dates[parent]:
                    x, _ = self.clock.identify(left, t)
                    y, _ = self.clock.identify(right, t)
                    if previous == (x, y):
                        continue
                    require(x is not None or y is not None, "return to an all-public parent state")
                    if x is not None and y is not None:
                        saved = xor(source.at(left, t), source.at(right, t))
                        self.seed_count += (previous[0] != x and previous[1] != y)
                    else:
                        saved = source.at(left if x is not None else right, t)
                    words.append(saved)
                    timeline.append(t)
                    previous = x, y
            self.data[parent] = tuple(words)
            self.changes[parent] = tuple(timeline)
        self.words = sum(map(len, self.data.values()))
        self.literal_words = sum(map(len, self.clock.births))
        require(self.words + self.seed_count == self.literal_words, "coded archive/load epochs disagree")

    def proof(self, slot, t):
        clock = self.clock
        route = tuple(clock.shape.path(slot))
        chosen = {parent: (own, sibling) for parent, own, sibling in route}
        joins, reads, other_dates = 0, 0, 0
        def inside(site, epoch):
            rank, free = clock.identify(site, epoch)
            if free is not None and site != 0:
                return free
            return evaluate(site, clock.births[site][rank])
        @cache
        def evaluate(site, epoch):
            nonlocal joins
            own, sibling = chosen[site]
            a, b = inside(own, epoch), opposite(site, own, sibling, epoch)
            joins += 1
            return self.combine(a, b) if clock.shape.kids[site][0] == own else self.combine(b, a)
        @cache
        def opposite(parent, own, sibling, epoch):
            nonlocal reads, other_dates
            s, free = clock.identify(sibling, epoch)
            if free is not None:
                return free
            reads += 1
            if self.cross_time:
                word = self.data[parent][s]
                own_dates = clock.births[own]
                if s == clock.identify(own, epoch)[0]:
                    return xor(word, inside(own, epoch))
                if s < len(own_dates):
                    other_dates += 1
                    return xor(word, inside(own, own_dates[s]))
            else:
                j = (clock.pair_index(parent, epoch) if hasattr(clock, "pair_index")
                     else bisect_right(self.changes[parent], epoch) - 1)
                require(j >= 0, "missing contemporaneous pair")
                word = self.data[parent][j]
                if clock.identify(own, epoch)[0] is not None:
                    return xor(word, inside(own, epoch))
            return word
        sides = tuple(opposite(parent, own, sibling, t) for parent, own, sibling in route)
        current = clock.identify(clock.shape.leaf[slot], t)[1]
        for (parent, own, sibling), side in zip(route, sides, strict=True):
            current = self.combine(current, side) if clock.shape.kids[parent][0] == own else self.combine(side, current)
        require(current == clock.identify(0, t)[1], "wrong historical native root")
        return sides, dict(generator_joins=joins, checked_joins=len(route), codeword_reads=reads, other_dates=other_dates)

    def values_wire(self):
        # Array cardinalities are supplied by the public topology/change clock. This file holds precisely the paid words.
        return b"".join(value for p in sorted(self.data) for value in self.data[p])

    @classmethod
    def reopen(cls, clock, combine, paid, *, cross_time=False):
        """Restore code arrays using just the supplied clock and paid words; no ordinary interior labels are needed."""
        obj = cls.__new__(cls)
        obj.clock, obj.combine, obj.cross_time = clock, combine, cross_time
        obj.data, obj.changes = {}, {}
        offset = 0
        for v, kids in enumerate(clock.shape.kids):
            if kids is None:
                continue
            l, r = kids
            timeline = []
            if cross_time:
                count = max(len(clock.births[l]), len(clock.births[r]))
            elif hasattr(clock, "pair_index"):
                count = clock.pair_index(v, clock.horizon) + 1
            else:
                before = (None, None)
                for t in clock.dates[v]:
                    pair = clock.identify(l, t)[0], clock.identify(r, t)[0]
                    if pair != before:
                        require(pair != (None, None), "unusable public default reversion")
                        timeline.append(t)
                        before = pair
                count = len(timeline)
            stop = offset + 32 * count
            require(stop <= len(paid), "truncated historical hash bank")
            obj.data[v] = tuple(paid[i:i + 32] for i in range(offset, stop, 32))
            obj.changes[v] = tuple(timeline)
            offset = stop
        require(offset == len(paid), "surplus historical hash bank words")
        obj.words = offset // 32
        obj.literal_words = sum(map(len, clock.births))
        obj.seed_count = obj.literal_words - obj.words
        return obj

    def clock_wire(self):
        # Fixed u64 fields, sufficient to reconstruct all version schedules. Excludes keys, originals and root values.
        out = bytearray(pack(">QQ", self.clock.horizon, len(self.clock.dates)))
        for dates, ranks in zip(self.clock.dates, self.clock.ranks, strict=True):
            out.extend(pack(">Q", len(dates)))
            for t, r in zip(dates, ranks, strict=True):
                out.extend(pack(">Q?", t, r is None))
        return bytes(out)


class LevelSamples:
    """Ordinary exact-root control which pays for every incarnation of its sampled spatial levels."""
    def __init__(self, source, radius):
        require(type(radius) is int and radius >= -1, "invalid off-path radius")
        self.clock, self.combine = Clock.freeze(source), source.combine
        self.radius = radius
        period = radius + 2
        levels = [0] * len(source.shape.spans)
        totals = [0] * period
        for i in range(1, len(levels)):
            levels[i] = levels[source.shape.parent[i]] + 1
            totals[levels[i] % period] += len(self.clock.births[i])
        sample = min(range(period), key=totals.__getitem__)
        self.bank = {(v, t): source.at(v, t) for v, starts in enumerate(self.clock.births)
                     if levels[v] % period == sample for t in starts}
        self.words = len(self.bank)

    def proof(self, slot, t):
        hashes = 0
        def descend(site, depth):
            nonlocal hashes
            rank, public = self.clock.identify(site, t)
            if public is not None:
                return public
            stamp = self.clock.births[site][rank]
            if (site, stamp) in self.bank:
                return self.bank[site, stamp]
            require(depth <= self.radius, "unsampled reconstruction outside the local radius")
            l, r = self.clock.shape.kids[site]
            hashes += 1
            return self.combine(descend(l, depth + 1), descend(r, depth + 1))
        sides = tuple(descend(v, 0) for _, _, v in self.clock.shape.path(slot))
        return sides, hashes
