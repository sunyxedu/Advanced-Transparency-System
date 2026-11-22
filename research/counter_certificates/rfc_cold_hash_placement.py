"""Exact historical singleton/consistency placement at a fixed perfect-cache block width."""

from bisect import bisect_right
from dataclasses import dataclass
import os

from packed_digit_runs import require
from rfc_cold_hash_archive import Reader, write_archive
from vindex_history import uint


def row_anchors(size, level, budget):
    """Return the minimum paid depths; None means a perfect-only demand is too costly."""
    heights = [h for h in reversed(range(size.bit_length())) if size & (1 << h)]
    if not heights:
        return ()
    last = len(heights) - 1
    costs = [(1 << h) - 1 if h < level else 0 for h in heights]
    sums = [0]
    for value in costs:
        sums.append(sums[-1] + 1 + value)
    ranges = []
    for i, h in enumerate(heights):
        d = min(h, level)
        base = sums[i] - i + (1 << d) - 1 - d
        # An included terminal of width 2^a replaces all smaller siblings
        # with one extra copy, raising their exact cost by a. The first peak
        # omits this terminal at a power-of-two old cut. The final old = new
        # consistency path is empty.
        max_terminal = h - 2 if i == 0 else h - (i == last)
        base += min(level - 1, max(0, max_terminal))
        available = budget - base
        if i == last:
            if available < 0:
                return None
            continue
        depth = i + 1
        if sums[last] - sums[depth] + costs[last] <= available:
            continue
        if available < 0 or depth == last:
            return None
        last_paid = bisect_right(sums, sums[depth] + available, depth, last) - 1
        ranges.append((last_paid, depth))
    result = []
    for end, start in sorted(ranges):
        if not result or result[-1] < start:
            result.append(end)
    return tuple(result)


@dataclass(frozen=True)
class ExactPlan:
    horizon: int
    budget: int
    width: int
    perfect_words: int
    suffix_words: int
    active_heads: int
    unissued_folds: int

    queries = 1
    windows = False

    @property
    def depth_bits(self):
        return max(1, (self.horizon.bit_length() - 1).bit_length())

    @property
    def key_bytes(self):
        return max(1, (((self.horizon << self.depth_bits) - 1).bit_length() + 7) // 8)

    def key(self, size, depth):
        value = (size << self.depth_bits) - 1 - depth
        return value.to_bytes(self.key_bytes, 'big')

    @property
    def catalogue_bytes(self):
        return 32 * self.perfect_words + (32 + self.key_bytes) * self.suffix_words

    @classmethod
    def options(cls, horizon, budget):
        require(uint(horizon) and uint(budget), 'invalid direct RFC capacity or budget')
        for level in range(1, max(2, horizon.bit_length() + 1)):
            count = heads = folds = 0
            for size in range(1, horizon + 1):
                anchors = row_anchors(size, level, budget)
                if anchors is None:
                    # Raising D can only increase each uncached perfect cost.
                    return
                if anchors:
                    count += len(anchors)
                    heads += 1
                    folds += size.bit_count() - 1 - anchors[0]
            width = 1 << level
            blocks = horizon // width
            yield cls(horizon, budget, width, 2 * blocks - blocks.bit_count(), count, heads, folds)


def write_exact(plan, leaves, perfect, suffix, index, publish, *, issued=None):
    level = plan.width.bit_length() - 1
    require(index.tell() == 0, 'nonempty native placement locator')

    def retain(size):
        depths = row_anchors(size, level, plan.budget)
        require(depths is not None, 'native layout exceeds its cold join budget')
        for depth in reversed(depths):
            index.write(plan.key(size, depth))
        return depths

    result = write_archive(plan, leaves, perfect, suffix, publish, issued=issued, retained=retain)
    require(index.tell() == plan.key_bytes * plan.suffix_words, 'incorrect native locator size')
    return result


class ExactReader(Reader):
    def __init__(self, plan, leaf, perfect, suffix, index):
        super().__init__(plan, leaf, perfect, suffix)
        self.index = index.fileno()
        require(os.fstat(self.index).st_size == plan.key_bytes * plan.suffix_words, 'wrong native locator length')

    def anchor(self, size, depth):
        if not self.plan.suffix_words:
            return size.bit_count() - 1, None, 0
        depths = row_anchors(size, self.plan.width.bit_length() - 1, self.plan.budget)
        require(depths is not None, 'infeasible cold history query')
        anchor = next((j for j in depths if j >= depth), None)
        if anchor is None:
            return size.bit_count() - 1, None, 0
        target = self.plan.key(size, anchor)
        width = self.plan.key_bytes
        lo, hi = 0, self.plan.suffix_words
        reads = 0
        while lo < hi:
            mid = (lo + hi) // 2
            key = os.pread(self.index, width, width * mid)
            require(len(key) == width, 'short native locator read')
            reads += 1
            if key == target:
                return anchor, mid, reads
            if key < target:
                lo = mid + 1
            else:
                hi = mid
        raise ValueError('missing native suffix locator')
