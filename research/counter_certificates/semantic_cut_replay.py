"""Forced historical membership from authenticated count/extrema and forward mapper observations."""

from dataclasses import dataclass

from packed_digit_runs import require


def interval(start, end):
    return (1 << end) - (1 << start)


@dataclass(frozen=True)
class Head:
    count: int
    first: int
    last: int

    @classmethod
    def of(cls, positions):
        if not positions:
            return cls(0, -1, -1)
        return cls(positions.bit_count(), (positions & -positions).bit_length() - 1,
                   positions.bit_length() - 1)

    def check(self, end):
        if self.count:
            require(0 <= self.first <= self.last < end and 0 < self.count <= self.last - self.first + 1
                    and (self.first == self.last) == (self.count == 1), "invalid semantic head")
        else:
            require(self.first == self.last == -1, "invalid empty semantic head")


EMPTY = Head(0, -1, -1)


@dataclass(frozen=True)
class Tail:
    count: int
    last: int

    @classmethod
    def of(cls, positions):
        return cls(positions.bit_count(), positions.bit_length() - 1)

    def check(self, end):
        require((0 < self.count <= self.last + 1 <= end) if self.count else self.last == -1,
                "invalid outer posting head")


EMPTY_TAIL = Tail(0, -1)


@dataclass(frozen=True)
class Gap:
    start: int
    end: int
    positive: int
    free: int
    count: int | None

    @classmethod
    def between(cls, start, end, before, after):
        require(0 <= start < end, "unordered observation cuts")
        before.check(start)
        if after is None:
            return cls(start, end, 0, interval(start, end), None)
        require(type(before) is type(after), "different sampled descriptor types")
        after.check(end)
        count = after.count - before.count
        require(0 <= count <= end - start, "nonmonotone posting count")
        if not count:
            require(before == after, "unchanged count changed its extrema")
            return cls(start, end, 0, 0, 0)
        require(start <= after.last, "incompatible successive last positions")
        positive = 1 << after.last
        low = start
        if isinstance(after, Head):
            require(after.first == before.first if before.count else after.first >= start,
                    "incompatible successive first positions")
            if not before.count:
                positive |= 1 << after.first
                low = after.first
        free = interval(low, after.last + 1) & ~positive
        count -= positive.bit_count()
        require(0 <= count <= free.bit_count(), "infeasible posting change")
        return cls(start, end, positive, free, count)

    def first_stop(self, truth, demanded):
        """Earliest prefix end forced by this actual membership tape and its sensitive coordinates."""
        relevant = self.free & demanded
        if not relevant:
            return self.start
        end = relevant.bit_length()
        if self.count is not None:
            ones = self.free & truth
            zeros = self.free & ~truth
            end = min(end, ones.bit_length(), zeros.bit_length())
        return max(self.start, end)

    def partial(self, observed, visited):
        """Return proven one bits and unresolved bits from the executed part of this gap."""
        scope = interval(self.start, self.end)
        seen = visited & scope
        require(not (observed ^ self.positive) & seen & ~self.free, "replay contradicts a fixed native bound")
        pending = self.free & ~seen
        positive = self.positive | (observed & self.free & seen)
        if self.count is not None:
            left = self.count - (observed & self.free & seen).bit_count()
            require(0 <= left <= pending.bit_count(), "replay contradicts authenticated count")
            if left == pending.bit_count():
                return positive | pending, 0
            if not left:
                return positive, 0
        return positive, pending


def demand(truth, windows):
    sensitive = 0
    for lo, hi, latest in windows:
        require(0 <= lo <= hi and type(latest) is bool, "invalid position window")
        span = interval(lo, hi)
        hits = truth & span
        if latest and hits:
            span = interval(hits.bit_length() - 1, hi)
        sensitive |= span
    return sensitive


def required_prefixes(by_key, actual, windows, restarts):
    """Pay the forward path to the last required observation after each genuine runnable start."""
    need = 0
    require(restarts and restarts[0] == 0 and all(a < b for a, b in zip(restarts, restarts[1:])),
            "unordered runnable starts")
    for key, queries in windows.items():
        starts = {g.start for g in by_key[key]} or {0}
        require(set(restarts) <= starts, "a runnable start needs its sampled counts")
        truth = actual[key]
        sensitive = demand(truth, queries)
        for gap in by_key[key]:
            need |= interval(gap.start, gap.first_stop(truth, sensitive))
    ends = []
    for i, start in enumerate(restarts):
        after = need >> start
        if i + 1 < len(restarts):
            after &= (1 << (restarts[i + 1] - start)) - 1
        if after:
            ends.append((start, start + after.bit_length()))
    return ends


def determine(positive, unresolved, lo, hi, latest):
    span = interval(lo, hi)
    known = positive & span
    if latest and known:
        known = 1 << (known.bit_length() - 1)
        span &= -known
    require(not unresolved & span, "unresolved historical window")
    return known


def positions(bits):
    while bits:
        low = bits & -bits
        yield low.bit_length() - 1
        bits ^= low
