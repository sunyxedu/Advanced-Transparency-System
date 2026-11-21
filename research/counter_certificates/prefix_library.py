"""Turn an overlapping, permanently available library of prefix proofs into a suffix schedule."""

from bisect import bisect_right
from itertools import accumulate, pairwise


def normalize_anchors(choices):
    """Normalize valid per-cut anchor lists. An anchor is a pack's latest original block."""
    count = len(choices)
    if not count:
        return ()
    base = 1 << (count-1).bit_length()
    maxima = [-1]*(2*base)
    changes = [[] for _ in range(count)]
    for t, raw in enumerate(choices):
        raw = tuple(raw)
        if any(type(a) is not int or not 0 <= a <= t for a in raw):
            raise ValueError("anchor outside the original prefix")
        anchors = sorted(set(raw))
        if not anchors or anchors[-1] != t:
            raise ValueError("uncovered latest original block")
        maxima[base+t] = anchors[0]
        for a, following in pairwise(anchors):
            changes[a+1].append((t,following))
    for p in reversed(range(1,base)):
        maxima[p] = max(maxima[2*p],maxima[2*p+1])

    def pivot(lo, hi):
        left, right = base+lo, base+hi
        best = -1
        while left < right:
            if left % 2:
                best = max(best,maxima[left])
                left += 1
            if right % 2:
                right -= 1
                best = max(best,maxima[right])
            left //= 2
            right //= 2
        return best

    ends = [0]*count
    ends[0] = count
    starts = [0]*count
    for lo in range(count):
        # Each active leaf t>=lo now stores the least anchor in B_t which is >=lo.
        for t, following in changes[lo]:
            p = base+t
            maxima[p] = following
            while p > 1:
                p //= 2
                maxima[p] = max(maxima[2*p],maxima[2*p+1])
        hi = ends[lo]
        while lo < hi:
            s = pivot(lo,hi)
            starts[s] = lo
            if s+1 < hi:
                ends[s+1] = hi
            hi = s
    return tuple(starts)


def normalize_library(sizes, packs, queries):
    """Check complete prefix unions then normalize. Pack bit masks refer to original unit ordinals."""
    sizes, packs, queries = tuple(sizes), tuple(packs), tuple(queries)
    if len(sizes) != len(queries) or any(type(n) is not int or n <= 0 for n in sizes):
        raise ValueError("invalid original block sizes or missing queries")
    ends = tuple(accumulate(sizes))
    horizon = ends[-1] if ends else 0
    if any(type(mask) is not int or mask <= 0 or mask.bit_length() > horizon for mask in packs):
        raise ValueError("invalid proof support")
    anchors = [bisect_right(ends,mask.bit_length()-1) for mask in packs]
    choices = []
    for end, query in zip(ends,queries,strict=True):
        union = 0
        used = []
        for p in query:
            if type(p) is not int or not 0 <= p < len(packs):
                raise ValueError("unknown proof referenced by a cut")
            union |= packs[p]
            used.append(anchors[p])
        if union != (1 << end)-1:
            raise ValueError("wrong coverage of the original prefix")
        choices.append(used)
    return normalize_anchors(choices)
