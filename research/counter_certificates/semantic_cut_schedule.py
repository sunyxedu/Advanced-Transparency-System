"""Minimum genuine BI sampling dates for a given semantic replay budget and historical windows."""

from bisect import bisect_right

from packed_digit_runs import require
from semantic_cut_replay import demand, positions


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


def optimum(n, dates, budget, actual, windows, *, first=True):
    """Terminal is independently checked and free here. All returned sampling dates are strict old cuts."""
    require(n >= 0 and budget >= 0 and all(0 < x < n for x in dates)
            and all(a < b for a, b in zip(dates, dates[1:])) and set(actual) == set(windows),
            "invalid historical sampling choices")
    sensitive = {k: demand(bits, windows[k]) for k, bits in actual.items()}
    lo, hi = -1, n
    best_dates = []
    while hi - lo > 1:
        mid = (lo + hi) // 2
        candidate = stab(constraints(actual, sensitive, mid, first=first), dates)
        if candidate is not None and len(candidate) <= budget:
            hi = mid
            best_dates = candidate
        else:
            lo = mid
    return hi, best_dates
