"""Packed native RFC cache for absolute cold join budgets on historical queries."""

from dataclasses import dataclass
import os

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path, inclusion_path
from rfc_consistency_budget import popcounts_through
from rfc_disk_paths import postorder
from vindex_history import uint


def suffix_words(histogram, allowance):
    return sum(count * (max(0, peaks - 2) // (allowance + 1))
               for peaks, count in enumerate(histogram))


def perfect_allowance(width, boundaries):
    """Canonical consistency and all empty perfect siblings at the query boundaries."""
    level = width.bit_length() - 1
    outside = width - 1 - level
    return max(outside + width - 2, (1 + boundaries) * outside)


@dataclass(frozen=True)
class Plan:
    horizon: int
    budget: int
    queries: int
    windows: bool
    width: int
    suffix_allowance: int
    perfect_words: int
    suffix_words: int

    @classmethod
    def choose(cls, horizon, budget, queries=1, *, windows=False):
        return min(cls.options(horizon, budget, queries, windows=windows),
                   key=lambda plan: (plan.perfect_words + plan.suffix_words, -plan.suffix_allowance))

    @classmethod
    def options(cls, horizon, budget, queries=1, *, windows=False):
        """All feasible dyadic widths under the uniform worst-case join bound."""
        require(uint(horizon) and uint(budget) and uint(queries) and queries
                and type(windows) is bool, 'bad archive horizon or query budget')
        if budget >= max(0, horizon - 1):
            width = 1 << max(1, horizon.bit_length())
            yield cls(horizon, budget, queries, windows, width, horizon.bit_length(), 0, 0)
            return
        histogram = popcounts_through(horizon)
        boundaries = queries * (2 if windows else 1)
        for level in range(1, max(2, horizon.bit_length() + 1)):
            width = 1 << level
            allowance = budget - perfect_allowance(width, boundaries)
            if allowance < 0:
                break
            blocks = horizon // width
            perfect = 2 * blocks - blocks.bit_count()
            ragged = suffix_words(histogram, allowance)
            yield cls(horizon, budget, queries, windows, width, allowance, perfect, ragged)


def write_archive(plan, leaves, perfect, suffix, publish, *, issued=None, retained=None):
    """Write both digest streams while producing roots on the supplied calendar.

    leaves supplies original RFC leaf digests in order. If issued(size) is true,
    publish(size, digest) receives the ordinary checkpoint root. None selects every
    size. Other cuts only compute suffixes selected for the historical cache.
    """
    require(perfect.tell() == suffix.tell() == 0, 'archive output must start at zero')
    peaks = []
    seen = carry = folds = 0
    period = plan.suffix_allowance + 1 if retained is None else None
    for seen, node in enumerate(leaves, 1):
        require(seen <= plan.horizon and type(node) is bytes and len(node) == 32,
                'invalid raw digest or excess input')
        width = 1
        while peaks and peaks[-1][0] == width:
            node = TreeHash.join(peaks.pop()[1], node)
            carry += 1
            width *= 2
            if width >= plan.width:
                perfect.write(node)
        peaks.append((width, node))
        issue = issued is None or issued(seen)
        depths = None if retained is None else retained(seen)
        shallowest = period if depths is None else min(depths, default=len(peaks))
        paid = iter(()) if depths is None else iter(reversed(depths))
        next_paid = next(paid, None)
        # All selected depths are produced on the way to the shallowest one.
        stop = 0 if issue else shallowest
        for depth in reversed(range(stop, len(peaks) - 1)):
            node = TreeHash.join(peaks[depth][1], node)
            folds += 1
            if depth and (depth % period == 0 if depths is None else depth == next_paid):
                suffix.write(node)
                if depths is not None:
                    next_paid = next(paid, None)
        if issue:
            publish(seen, node)
    require(seen == plan.horizon and perfect.tell() == 32 * plan.perfect_words
            and suffix.tell() == 32 * plan.suffix_words, 'incomplete archive')
    return carry, folds


class Reader:
    """Detach from the writer. Both digest tables have arithmetic positions."""

    def __init__(self, plan, leaf, perfect, suffix):
        self.plan = plan
        self.leaf = leaf
        self.perfect = perfect.fileno()
        self.suffix = suffix.fileno()
        require(os.fstat(self.perfect).st_size == 32 * plan.perfect_words
                and os.fstat(self.suffix).st_size == 32 * plan.suffix_words,
                'wrong native archive length')

    def cut(self, size):
        require(uint(size) and size <= self.plan.horizon, 'invalid historical size')
        return Cut(self, size)

    def anchor(self, size, depth):
        terminal = size.bit_count() - 1
        allowance = self.plan.suffix_allowance
        period = allowance + 1
        anchor = min(terminal, ((depth + allowance) // period) * period)
        if anchor == terminal:
            return terminal, None, 0
        previous = suffix_words(popcounts_through(size - 1), allowance)
        return anchor, previous + (terminal - 1) // period - anchor // period, 0


class Cut:
    def __init__(self, reader, size):
        self.reader = reader
        self.n = size
        self.fresh = self.leaf_reads = self.digest_reads = self.locator_reads = 0

    def _read(self, descriptor, index):
        node = os.pread(descriptor, 32, 32 * index)
        require(len(node) == 32, 'short native archive read')
        self.digest_reads += 1
        return node

    def _perfect(self, start, size):
        if size == 1:
            self.leaf_reads += 1
            node = self.reader.leaf(start)
            require(type(node) is bytes and len(node) == 32, 'missing original leaf hash')
            return node
        width = self.reader.plan.width
        if size >= width:
            level = (size // width).bit_length() - 1
            return self._read(self.reader.perfect, postorder((start + size) // width, level))
        half = size // 2
        self.fresh += 1
        return TreeHash.join(self._perfect(start, half), self._perfect(start + half, half))

    def subroot(self, start, size):
        require(uint(start) and uint(size) and size and start + size <= self.n, 'bad native subtree')
        if not size & (size - 1):
            require(start % size == 0, 'unaligned perfect subtree')
            return self._perfect(start, size)
        require(start and start + size == self.n, 'expected proper historical RFC suffix')
        depth = self.n.bit_count() - size.bit_count()
        anchor, address, reads = self.reader.anchor(self.n, depth)
        self.locator_reads += reads
        left = []
        for _ in range(depth, anchor):
            split = 1 << (size.bit_length() - 1)
            left.append(self._perfect(start, split))
            start += split
            size -= split
        if address is None:
            node = self._perfect(start, size)
        else:
            node = self._read(self.reader.suffix, address)
        for sibling in reversed(left):
            node = TreeHash.join(sibling, node)
        self.fresh += len(left)
        return node

    def inclusion(self, position):
        return inclusion_path(self, position)

    def consistency(self, first):
        return consistency_path(self, first)

    def frontier(self, spans):
        """Return maximal undisclosed subtrees, in left-to-right order.

        spans are nonempty, ordered disjoint half-open intervals. In point mode
        each must be one leaf. An empty request has an empty reply.
        """
        plan = self.reader.plan
        spans = tuple(spans)
        require(len(spans) <= plan.queries, 'too many requested ranges')
        last = 0
        for a, b in spans:
            require(uint(a) and uint(b) and last <= a < b <= self.n
                    and (plan.windows or b == a + 1), 'invalid original range')
            last = b
        if not spans:
            return ()
        proof = []
        current = 0

        def descend(start, size):
            nonlocal current
            stop = start + size
            while current < len(spans) and spans[current][1] <= start:
                current += 1
            if current == len(spans) or stop <= spans[current][0]:
                proof.append(self.subroot(start, size))
            elif spans[current][0] > start or spans[current][1] < stop:
                split = split_size(size)
                descend(start, split)
                descend(start + split, size - split)

        descend(0, self.n)
        return tuple(proof)
