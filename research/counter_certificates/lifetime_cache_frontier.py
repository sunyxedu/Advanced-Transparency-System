"""Optimize a direct native digest cache and certify its size with original publication dates."""

from bisect import bisect_left
from collections import Counter
from heapq import heappop, heappush
from itertools import accumulate
from math import inf


def _prices(values):
    if any(type(x) is not int or x < 0 for x in values):
        raise ValueError("expected nonnegative integral costs")


def _intervals(epochs, periods):
    for first, last in periods:
        if not (type(first) is int and type(last) is int and 0 <= first <= last < epochs):
            raise ValueError("interval outside the publication calendar")


def minimum_cache(periods, budgets):
    """Indices to retain, for unit digest storage and unit fresh evaluation per active missed term."""
    _prices(budgets)
    epochs = len(budgets)
    _intervals(epochs, periods)
    starts = [[] for _ in budgets]
    for i, (first, _) in enumerate(periods):
        starts[first].append(i)
    expires = [0] * (epochs + 1)
    farthest = []
    kept = bytearray(len(periods))
    active = 0
    for date, (born, budget) in enumerate(zip(starts, budgets, strict=True)):
        active -= expires[date]
        for i in born:
            last = periods[i][1]
            heappush(farthest, (-last, i))
            expires[last + 1] += 1
        active += len(born)
        while active > budget:
            negative_last, i = heappop(farthest)
            last = -negative_last
            if last < date:
                raise RuntimeError("expired entry hid a live interval")
            kept[i] = 1
            expires[last + 1] -= 1
            active -= 1
    return kept


def missing_counts(periods, kept, epochs):
    """Evaluate the actual candidate at every date using an independent difference scan."""
    _intervals(epochs, periods)
    changes = [0] * (epochs + 1)
    for (first, last), retained in zip(periods, kept, strict=True):
        if retained not in (0, 1):
            raise ValueError("invalid cache bit")
        if not retained:
            changes[first] += 1
            changes[last + 1] -= 1
    return list(accumulate(changes))[:-1]


class _Scores:
    """Range additions, point insertion and range minimum with its predecessor date."""

    def __init__(self, size):
        self.width = 1 << (size - 1).bit_length()
        self.best = [(inf, i) for i in range(2 * self.width)]
        self.lazy = [0] * (2 * self.width)

    def _shift(self, node, delta):
        value, index = self.best[node]
        self.best[node] = value + delta, index
        self.lazy[node] += delta

    def _push(self, node):
        delta = self.lazy[node]
        if delta:
            self._shift(2 * node, delta)
            self._shift(2 * node + 1, delta)
            self.lazy[node] = 0

    def put(self, index, value):
        node = 1
        lo, hi = 0, self.width
        while hi - lo > 1:
            self._push(node)
            mid = (lo + hi) // 2
            if index < mid:
                hi, node = mid, 2 * node
            else:
                lo, node = mid, 2 * node + 1
        self.best[node] = value, index
        self.lazy[node] = 0
        while node > 1:
            node //= 2
            self.best[node] = min(self.best[2 * node], self.best[2 * node + 1])

    def add(self, start, stop, delta):
        def visit(node, lo, hi):
            if start <= lo and hi <= stop:
                self._shift(node, delta)
                return
            self._push(node)
            mid = (lo + hi) // 2
            if start < mid:
                visit(2 * node, lo, mid)
            if mid < stop:
                visit(2 * node + 1, mid, hi)
            self.best[node] = min(self.best[2 * node], self.best[2 * node + 1])

        if start < stop and delta:
            visit(1, 0, self.width)

    def minimum(self, start, stop):
        def visit(node, lo, hi):
            if start <= lo and hi <= stop:
                return self.best[node]
            self._push(node)
            mid = (lo + hi) // 2
            if stop <= mid:
                return visit(2 * node, lo, mid)
            if start >= mid:
                return visit(2 * node + 1, mid, hi)
            return min(visit(2 * node, lo, mid), visit(2 * node + 1, mid, hi))

        return visit(1, 0, self.width)


def _calendar(weights, fees, windows, bounds=None):
    epochs = len(fees)
    _intervals(epochs, weights)
    _intervals(epochs, windows)
    events = [Counter() for _ in range(epochs + 2)]
    for (first, last), weight in weights.items():
        events[first + 1][first + 1] += weight
        events[last + 2][first + 1] -= weight
    required = [0] * (epochs + 2)
    for first, last in windows:
        required[last + 2] = max(required[last + 2], first + 1)
    scores = _Scores(epochs + 1)
    scores.put(0, 0)
    lower = 0
    previous = [0] * (epochs + 2)
    for date in range(1, epochs + 2):
        for end, change in events[date].items():
            scores.add(0, end, change)
        lower = max(lower, required[date])
        if bounds is not None:
            lower = max(lower, bounds[date])
        price, previous[date] = scores.minimum(lower, date)
        if date <= epochs:
            scores.put(date, price + fees[date - 1])
    dates = []
    at = previous[-1]
    while at:
        dates.append(at - 1)
        at = previous[at]
    return price, dates[::-1]


def cache_certificate(periods, budgets):
    """Find a matching lower-bound witness independently of the primal cache algorithm."""
    _prices(budgets)
    weights = {interval: -n for interval, n in Counter(periods).items()}
    price, dates = _calendar(weights, budgets, ())
    return -price, dates


def snapshot_calendar(periods, fees, windows, weights=None):
    """Choose private materialization dates, charging each distinct shared term once over all dates."""
    _prices(fees)
    if weights is None:
        combined = Counter(periods)
    else:
        _prices(weights)
        combined = Counter()
        for interval, weight in zip(periods, weights, strict=True):
            combined[interval] += weight
    return _calendar(combined, fees, windows)


def snapshot_cache(periods, budgets, *, tie_weights=None):
    """Exact best union of entire old snapshots under the same per-date fresh hash limits."""
    _prices(budgets)
    epochs = len(budgets)
    _intervals(epochs, periods)
    if tie_weights is not None:
        _prices(tie_weights)
        if len(tie_weights)!=len(periods):
            raise ValueError("different snapshot retention prices")
    if not epochs:
        return 0, []
    grouped = Counter(periods)
    born = [[] for _ in range(epochs + 1)]
    ended = [[] for _ in range(epochs + 2)]
    for (first, last), n in grouped.items():
        born[first + 1].append((last, n))
        ended[last + 2].append((first, last, n))
    slack = _Scores(epochs)
    for t, budget in enumerate(budgets):
        slack.put(t, budget)
    lower = 0
    bounds = [0] * (epochs + 2)
    for right in range(1, epochs + 2):
        for first, last, n in ended[right]:
            if first + 1 > lower:
                slack.add(first, last + 1, -n)
        while slack.minimum(0, epochs)[0] < 0:
            lower += 1
            for last, n in born[lower]:
                if last + 2 <= right:
                    slack.add(lower - 1, last + 1, n)
        bounds[right] = lower
    if tie_weights is None:
        return _calendar(grouped, [0] * epochs, (), bounds)
    dominance=1+sum(tie_weights)
    prices=Counter()
    for interval,weight in zip(periods,tie_weights,strict=True):
        prices[interval]+=dominance-weight
    _,dates=_calendar(prices, [0]*epochs, (), bounds)
    return hit_count(periods,dates),dates


def hit_count(periods, dates):
    """Count distinct terms available on at least one listed original date."""
    if any(a >= b for a, b in zip(dates, dates[1:])):
        raise ValueError("certificate dates must be increasing")
    count = 0
    for first, last in periods:
        i = bisect_left(dates, first)
        count += i < len(dates) and dates[i] <= last
    return count
