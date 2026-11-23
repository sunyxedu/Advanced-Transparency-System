"""Calculate the forced historical state using intervals and sorted sparse posting positions."""

from bisect import bisect_left

from packed_digit_runs import require
from semantic_cut_replay import Ranges
from semantic_cut_schedule import Sensitive


def original_prefix(n, gaps, actual, windows):
    stop = 0
    for key, blocks in gaps.items():
        hits = actual[key]
        sensitive = Sensitive(n, hits, windows[key])
        for g in blocks:
            target = sensitive.last(g.lo, g.hi)
            if target < 0 or g.count in (0, g.hi - g.lo):
                continue
            if g.count is not None:
                p = bisect_left(hits, g.hi) - 1
                require(p >= 0 and hits[p] >= g.lo, "inconsistent original positive count")
                last_one = hits[p]
                last_zero = g.hi - 1
                while p >= 0 and hits[p] == last_zero and last_zero >= g.lo:
                    last_zero -= 1
                    p -= 1
                require(last_zero >= g.lo, "inconsistent original negative count")
                target = min(target, last_one, last_zero)
            stop = max(stop, target + 1)
    return stop


def knowledge(blocks, observed, prefix):
    positive, unknown = [], []
    for g in blocks:
        positive.extend((p, p + 1) for p in g.fixed)
        begin = bisect_left(observed, g.start)
        end = bisect_left(observed, min(prefix, g.end))
        seen = fixed = 0
        for i in range(begin, end):
            p = observed[i]
            if g.lo <= p < g.hi:
                positive.append((p, p + 1))
                seen += 1
            else:
                require(p in g.fixed, "original mapper contradicted authenticated posting bounds")
                fixed += 1
        require(fixed == sum(p < prefix for p in g.fixed), "original mapper omitted a known posting")
        lo = min(g.hi, max(g.lo, prefix))
        left = None if g.count is None else g.count - seen
        require(left is None or 0 <= left <= g.hi - lo, "original mapper contradicted posting count")
        if lo < g.hi and left != 0:
            (positive if left == g.hi - lo else unknown).append((lo, g.hi))
    return Ranges(positive), Ranges(unknown)


def answer(state, lo, hi, latest):
    positive, unknown = state
    hit = positive.last(lo, hi) if latest else -1
    require(unknown.last(max(hit, lo), hi) < 0, "unresolved historical original window")
    if latest:
        return (hit,) if hit >= 0 else ()
    return tuple(positive.elements(lo, hi))
