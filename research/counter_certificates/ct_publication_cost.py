"""Exact internal-hash cost and optional count-gap calendar for standard CT roots."""

from collections import deque

from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


def internal_hashes(cuts):
    last = folds = 0
    for stop in cuts:
        if type(stop) is not int or stop < last:
            raise ValueError("cuts must be nondecreasing nonnegative integers")
        if stop != last:
            folds += stop.bit_count()-1
            last = stop
    return last-last.bit_count()+folds


def optimal_calendar(size, gap, mandatory=(), *, publication_cost=0):
    """Minimize hashes plus per-head cost, then the number of published positive heads."""
    if type(size) is not int or size < 0 or type(gap) is not int or gap < 1:
        raise ValueError("invalid calendar bounds")
    if type(publication_cost) is not int or publication_cost < 0:
        raise ValueError("invalid publication cost")
    required = set()
    for t in mandatory:
        if type(t) is not int or not 0 <= t <= size:
            raise ValueError("mandatory cut outside the horizon")
        required.add(t)
    scores = deque([(0, (0, 0))])
    previous = [0]
    for stop in range(1, size+1):
        while scores[0][0] < stop-gap:
            scores.popleft()
        parent, best = scores[0]
        score = (best[0]+stop.bit_count()-1+publication_cost, best[1]+1)
        previous.append(parent)
        if stop in required:
            scores.clear()
        while scores and scores[-1][1] >= score:
            scores.pop()
        scores.append((stop, score))
    cuts = []
    current = size
    while current:
        cuts.append(current)
        current = previous[current]
    cuts.reverse()
    return tuple(cuts)


class Heads:
    """Compute prescribed heads online, reusing the cached digest on repeated publications."""

    def __init__(self, domain=TreeHash, *, retain=False):
        self.directory = Directory(domain, retain)
        self.published_size = 0
        self.digest = domain.empty

    def append(self, record):
        if type(record) is not bytes:
            raise ValueError("expected raw leaf input bytes")
        self.directory.append_leaf(self.directory.domain.leaf(record))

    def publish(self):
        size = self.directory.count
        if size != self.published_size:
            # The lowest occupied peak is rightmost in source order.
            occupied = size
            result = None
            while occupied:
                height = (occupied & -occupied).bit_length()-1
                peak = self.directory.peaks[height]
                result = peak if result is None else self.directory.domain.join(peak, result)
                occupied &= occupied-1
            self.digest = result
            self.published_size = size
        return self.digest
