"""Exact calendar for coalesced updates of the original raw root and a full binary map."""

from collections import deque
from dataclasses import dataclass

from packed_digit_runs import require


def path_union(height, changes):
    """Maximum number of changed internal nodes, counting shared ancestors once."""
    if changes == 0:
        return 0
    r = min(height, (changes - 1).bit_length())
    return (1 << r) - 1 + (height-r) * changes


def raw_perfect(size):
    return size - size.bit_count()


def charge(start, height, cuts):
    last = 0
    raw = directory = 0
    for end in cuts:
        require(end > last, "nonincreasing publication sizes")
        raw += (start + end).bit_count() - 1
        directory += path_union(height, end-last)
        last = end
    return raw + raw_perfect(start+last) - raw_perfect(start), directory


class Band:
    def __init__(self, lo, hi, slope, fixed):
        self.lo, self.hi = lo, hi
        self.slope, self.fixed = slope, fixed
        self.queue = deque()

    def best(self, end, scores):
        new = end - self.lo
        if new < 0:
            return None
        key = scores[new % len(scores)] - self.slope * new
        while self.queue and self.queue[-1][1] >= key:
            self.queue.pop()
        self.queue.append((new,key))
        while self.queue[0][0] < end - self.hi:
            self.queue.popleft()
        start, smallest = self.queue[0]
        return smallest + self.slope * end + self.fixed, start


def bands(height, gap):
    # The final constant band also covers windows longer than the whole key set.
    result = []
    lower = 1
    for r in range(min(height, (gap-1).bit_length()) + 1):
        upper = gap if r == height else min(gap,1 << r)
        result.append(Band(lower,upper,height-r,(1 << r)-1))
        lower = upper + 1
    return result


@dataclass(frozen=True, slots=True)
class Plan:
    hashes: int
    cuts: tuple | None


def optimal(start, height, length, gap, *, keep_cuts=False):
    require(type(start) is int and type(height) is int and type(length) is int and
            type(gap) is int and height >= 0 and start >= 1 << height and length >= 0 and gap >= 1,
            "invalid initial full dictionary or publication horizon")
    if not length:
        return Plan(0, () if keep_cuts else None)
    limit = min(length,gap)
    scores = [0] * (limit+1)
    parent = [0] * (length+1) if keep_cuts else None
    queues = bands(height,limit)
    for end in range(1,length+1):
        best, where = min(value for queue in queues if (value := queue.best(end,scores)) is not None)
        scores[end % len(scores)] = best + (start + end).bit_count() - 1
        if parent is not None:
            parent[end] = where
    total = scores[length % len(scores)] + raw_perfect(start+length) - raw_perfect(start)
    if parent is None:
        return Plan(total,None)
    cuts = []
    end = length
    while end:
        cuts.append(end)
        end = parent[end]
    return Plan(total,tuple(reversed(cuts)))
