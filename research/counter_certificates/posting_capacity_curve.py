"""All minimum UPA1 proof sizes for appending literal positions to one original posting root."""

from bisect import bisect_right
from dataclasses import dataclass

from ct_semantic_index import varint
from ordinal_posting_guards import OPAQUE
from packed_digit_runs import require
from vindex_cardinality import spine
from vindex_history import uint


@dataclass(frozen=True, slots=True)
class Tier:
    first: int
    last: int | None
    price: int
    first_exact: int
    chosen: int | None
    boundary: tuple


class Curve:
    """One maximum-capacity representative per distinct minimum byte price for positive suffix lengths."""

    def __init__(self, n, positions, start=0):
        require(uint(n) and n <= len(positions) and uint(start), 'invalid old posting parameters')
        ranks = []
        rank = 0
        for h in spine(n) if n else ():
            rank += 1 << h
            ranks.append(rank)
        self._init(n, [positions[r - 1] for r in ranks], positions[n - 1] if n else None, start)

    @classmethod
    def from_spine(cls, n, ends, last, start=0):
        """Use the existing old count and actual right endpoints without an addressable full occurrence vector."""
        obj = cls.__new__(cls)
        obj._init(n, ends, last, start)
        return obj

    def _init(self, n, ends, last, start):
        require(uint(n) and uint(start), 'invalid old posting parameters')
        self.n = n
        self.heights = tuple(spine(n)) if n else ()
        m = len(self.heights)
        self.last = last
        self.ranks = []
        self.ends = tuple(ends)
        self.typed = []
        self.blocks = []
        self.tiers = []
        self.lows = []
        self.prices = []
        require(len(self.ends) == m, 'incomplete old posting endpoints')
        if not n:
            require(self.last is None, 'unexpected last position for empty history')
            self._add(1, None, 0, 0, None, OPAQUE)
            return
        require(uint(self.last) and start <= self.last < (1 << 64) - 1, 'invalid old last position')
        rank, prior = 0, start - 1
        for h, p in zip(self.heights, self.ends, strict=True):
            rank += 1 << h
            require(uint(p) and p < self.last and p - prior >= 1 << h, 'infeasible old ordinal gap')
            self.ranks.append(rank)
            self.typed.append(32 * (h - 1) + len(varint(p)))
            prior = p
        base = 5 + len(varint(self.last)) + 33 * m
        if not m:
            self._add(1, None, base, 0, None, OPAQUE)
            return

        # For a fully exact plateau, its rightmost endpoint is mandatory. A further
        # endpoint is needed only until the ordinal gap is too large to prohibit a rise.
        left = 0
        while left < m:
            right = left
            while right + 1 < m and self.heights[right + 1] == self.heights[right] - 1:
                right += 1
            previous = start - 1 if not left else self.ends[left - 1]
            before = 0 if not left else self.ranks[left - 1]
            chosen = left
            unit = 1 << self.heights[left]
            for j in range(left + 1, right + 1):
                if self.ends[j] - previous - (self.ranks[j] - before) < unit:
                    chosen = j
            complete = self.typed[right] + (self.typed[chosen] if chosen != right else 0)
            self.blocks.append((left, right, chosen, complete))
            left = right + 1

        # No old peak crosses the suffix. The smallest old peak alone has to fit L=k+1.
        smallest = self.heights[-1]
        for b in range(1, smallest + 1):
            equal = smallest == b
            fee = self.typed[-1] if equal else 32 * b
            self._add(1 << (b - 1), (1 << b) - 1, base + fee, m, None,
                      ('equal' if equal else 'min', b))

        later = 0
        for s, right, count_choice, count_price in reversed(self.blocks):
            x = n - 1 - (self.ranks[s - 1] if s else 0)
            if not s:
                first = 2 * (1 << self.heights[s]) - x
                self._add(first, None, base + later + count_price, s, count_choice, OPAQUE)
            else:
                self._crossing(s, right, x, start, base + later + self.typed[right])
            later += count_price

    def _add(self, first, last, price, s, choice, guard):
        if self.tiers:
            previous = self.tiers[-1]
            require(previous.last == first - 1 and previous.price <= price, 'broken capacity frontier')
            if previous.price == price:
                self.tiers[-1] = Tier(previous.first, last, price, s, choice, guard)
                return
        else:
            require(first == 1, 'missing initial append capacity')
        self.tiers.append(Tier(first, last, price, s, choice, guard))
        self.lows.append(first)
        self.prices.append(price)

    def _crossing(self, s, right, x, start, base):
        small, high = self.heights[s], self.heights[s - 1]
        unit, columns = 1 << small, (1 << s) - 1
        partial = []
        typed = None
        for j in range(s, right + 1):
            w = self.typed[j] if j != right else 0
            mass = self.ranks[j] - self.ranks[s - 1]
            if j == s or self.ends[j] - self.ends[s - 1] - mass < unit:
                candidate = self.typed[s - 1] + w, j, ('equal', high)
                typed = candidate if typed is None else min(typed, candidate)
            delta = self.ends[j] - start + 1 - mass - unit
            d = (delta // columns).bit_length() if j != s and delta >= 0 else 0
            if d <= high:
                partial.append((d, w, j))

        # d increases with j. Split the optimum at d=b and move its boundary
        # once, using precomputed suffix winners beyond that boundary.
        suffix = [None] * (len(partial) + 1)
        for i in reversed(range(len(partial))):
            d, w, j = partial[i]
            c = 32 * d + w, j, ('min', d)
            suffix[i] = c if suffix[i + 1] is None else min(c, suffix[i + 1])
        cursor = 0
        prefix = None
        for b in range(small + 2, high + 1):
            while cursor < len(partial) and partial[cursor][0] <= b:
                _, w, j = partial[cursor]
                prefix = (w, j) if prefix is None else min(prefix, (w, j))
                cursor += 1
            fee, j, guard = min(typed, (32 * b + prefix[0], prefix[1], ('min', b)))
            if suffix[cursor] is not None:
                fee, j, guard = min((fee, j, guard), suffix[cursor])
            self._add((1 << (b - 1)) - x, (1 << b) - 1 - x, base + fee, s, j, guard)

    def tier(self, k):
        require(uint(k) and k > 0, 'expected a positive append count')
        return self.tiers[bisect_right(self.lows, k) - 1]

    def fee(self, k):
        return self.tier(k).price

    def capacity(self, budget):
        """Zero means no nonempty suffix; None means any representable legal suffix."""
        require(type(budget) is int and budget >= 0, 'invalid proof budget')
        i = bisect_right(self.prices, budget) - 1
        return self.tiers[i].last if i >= 0 else 0

    def guards(self, k):
        tier = self.tier(k)
        result = [OPAQUE] * len(self.heights)
        if tier.first_exact:
            result[tier.first_exact - 1] = tier.boundary
        for left, right, choice, _ in self.blocks:
            if left >= tier.first_exact:
                j = tier.chosen if left == tier.first_exact else choice
                result[right] = 'equal', self.heights[right]
                result[j] = 'equal', self.heights[j]
        return result

    def packet(self, cut, k):
        """Emit a strongest minimum-price witness at this price using the original archived subroots."""
        tier = self.tier(k)
        require(cut.n == self.n, 'a different archived posting root was selected')
        if not self.n:
            return b''
        out = bytearray(b'UPA1' + varint(self.last) + bytes([len(self.heights)]))
        for i, (kind, d) in enumerate(self.guards(k)):
            end, h = self.ranks[i], self.heights[i]
            typed = kind == 'equal'
            out.append(2 * d + typed)
            if typed:
                out.extend(varint(self.ends[i]))
            else:
                width = 1 << (h - d)
                out.extend(cut.subroot(end - width, width))
            for j in range(h - d, h):
                out.extend(cut.subroot(end - (1 << (j + 1)), 1 << j))
        require(len(out) == tier.price, 'UPA1 witness diverged from its capacity price')
        return bytes(out)
