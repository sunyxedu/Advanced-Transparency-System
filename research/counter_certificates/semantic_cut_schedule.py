"""Minimum genuine BI sampling dates for a given semantic replay budget and historical windows."""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass

from packed_digit_runs import require
from semantic_cut_replay import positions


def constraints(actual, sensitive, prefix, *, first=True):
    """For each distinct right endpoint retain its tightest possible left endpoint."""
    ends = {}
    for key, truth in actual.items():
        hits = list(positions(truth))
        if len(hits) < 2 + first:
            continue
        start = max(prefix, hits[0] + 1) if first else prefix
        last_hit = [-1, -1]
        last_sensitive_hit = [-1, -1]
        p = bisect_right(hits, start)
        for j in range(start, hits[-1]):
            while hits[p] <= j:
                p += 1
            value = (truth >> j) & 1
            selected = (sensitive[key] >> j) & 1
            i = last_hit[1 - value] if selected else last_sensitive_hit[1 - value]
            if i >= start:
                right = hits[p]
                ends[right] = max(ends.get(right, 0), i + 1)
            last_hit[value] = j
            if selected:
                last_sensitive_hit[value] = j
    return ends


def stab(ends, dates):
    selected = []
    for right, left in sorted(ends.items()):
        if selected and selected[-1] >= left:
            continue
        k = bisect_right(dates, right)
        if not k or dates[k - 1] < left:
            return None
        selected.append(dates[k - 1])
    return selected


class Sensitive:
    def __init__(self, n, postings, queries):
        spans = []
        for lo, hi, latest in queries:
            require(0 <= lo <= hi <= n and type(latest) is bool, "invalid query range")
            if latest:
                j = bisect_left(postings, hi)
                if j and postings[j - 1] >= lo:
                    lo = postings[j - 1]
            if lo < hi:
                spans.append((lo, hi))
        self.starts, self.ends = [], []
        for lo, hi in sorted(spans):
            if self.ends and lo <= self.ends[-1]:
                self.ends[-1] = max(self.ends[-1], hi)
            else:
                self.starts.append(lo)
                self.ends.append(hi)

    def last(self, lo, hi):
        index = bisect_left(self.starts, hi) - 1
        if index >= 0 and min(hi, self.ends[index]) > lo:
            return min(hi, self.ends[index]) - 1
        return -1


def sparse_constraints(n, postings, windows, *, first):
    """One tight interval per right true posting, independent of raw span lengths."""
    ends = {}
    for key, hits in postings.items():
        require(all(0 <= p < n for p in hits) and all(a < b for a, b in zip(hits, hits[1:])),
                "unordered original posting positions")
        sensitive = Sensitive(n, hits, windows[key])
        if len(hits) < 2 + first:
            continue
        start = hits[0] + 1 if first else 0
        previous_zero = hits[0] - 1 if not first else -1
        sensitive_zero = sensitive.last(0, hits[0]) if not first else -1
        previous_one = sensitive_one = -1
        for hit, right in zip(hits, hits[1:]):
            candidate = -1
            if hit >= start:
                present = sensitive.last(hit, hit + 1) >= 0
                candidate = previous_zero if present else sensitive_zero
                previous_one = hit
                if present:
                    sensitive_one = hit
            lo = max(start, hit + 1)
            if lo < right:
                last = sensitive.last(lo, right)
                candidate = max(candidate, previous_one if last >= 0 else sensitive_one)
                previous_zero = right - 1
                if last >= 0:
                    sensitive_zero = last
            if candidate >= 0:
                ends[right] = max(ends.get(right, 0), candidate + 1)
    return ends


@dataclass(frozen=True)
class Frontier:
    thresholds: tuple
    cuts: tuple
    floor: int

    def plan(self, budget):
        require(type(budget) is int and budget >= 0, "invalid sample budget")
        stop = self.thresholds[budget] if budget < len(self.cuts) else self.floor
        # A floor can tie the last paid threshold. That point gives no additional reduction.
        count = min(budget, len(self.cuts))
        if count and self.thresholds[count - 1] == stop:
            count -= 1
        return stop, list(reversed(self.cuts[:count]))


def frontier(n, dates, postings, windows, *, first=True):
    require(n >= 0 and all(0 < x < n for x in dates)
            and all(a < b for a, b in zip(dates, dates[1:])) and set(postings) == set(windows),
            "invalid historical sampling choices")
    ends = sparse_constraints(n, postings, windows, first=first)
    thresholds, selected = [], []
    floor = 0
    for left, right in sorted(((lo, hi) for hi, lo in ends.items()), key=lambda x: (-x[0], x[1])):
        if selected and selected[-1] <= right:
            continue
        i = bisect_left(dates, left)
        if i == len(dates) or dates[i] > right:
            floor = left
            break
        thresholds.append(left)
        selected.append(dates[i])
    return Frontier(tuple(thresholds), tuple(selected), floor)


def optimum(n, dates, budget, actual, windows, *, first=True):
    """Compact-bitmap entry point. frontier accepts sorted postings directly for sparse or very large horizons."""
    return frontier(n, dates, {k: list(positions(v)) for k, v in actual.items()}, windows, first=first).plan(budget)
