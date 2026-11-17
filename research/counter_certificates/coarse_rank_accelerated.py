"""Retain selected temporal levels and reconstruct contiguous sorted slices in bulk."""

from coarse_rank_catalog import Catalog
from coarse_rank_sample_directory import IndexedPositions
from coarse_rank_source import SummarySuite
from coarse_rank_summaries import SummaryTape
from packed_digit_runs import Packed, mask, merge, require


class IntervalCatalog(Catalog):
    def __init__(self, shape, data, children, routes, keep):
        super().__init__(shape, data, children, routes)
        if keep:
            self.base = data

    def slice(self, start, stop, work=None):
        p = self.shape.layout
        require(0 <= start <= stop <= self.shape.entries, 'catalog slice')
        if work is not None:
            work['nodes'] += 1
        if self.base is not None or start == stop:
            out = Packed(p)
            out.size = stop-start
            for pos in range(start, stop, p.lanes):
                word, available = self.base.window(pos)
                take = min(available, stop-pos)
                out.words.append(word & mask(take*p.width))
            if work is not None:
                work['leaf_windows'] += len(out.words)
            return out
        first, last = self.routes.rank1(start), self.routes.rank1(stop)
        if first == last:
            return self.children[0].slice(start-first, stop-last, work)
        if start-first == stop-last:
            return self.children[1].slice(first, last, work)
        left = self.children[0].slice(start-first, stop-last, work)
        right = self.children[1].slice(first, last, work)
        out, _ = merge(left, right)
        if work is not None:
            work['merged_windows'] += len(out.words)
        return out


class AcceleratedTape(SummaryTape):
    def __init__(self, profile, retained_every, seed=None, sample_stride=None):
        require(type(retained_every) is int and retained_every >= 1, 'retained level spacing')
        self.sample_stride = profile.group if sample_stride is None else sample_stride
        require(type(self.sample_stride) is int and 1 <= self.sample_stride <= profile.group,
                'private posting sample stride')
        self.retained_every, self.private_seed = retained_every, seed
        super().__init__(profile)

    def make_positions(self, profile):
        return IndexedPositions(profile.width, profile.layout.bits, self.sample_stride, self.private_seed)

    def make_catalog(self, data, children, routes):
        height = (data.size//self.p.group).bit_length()-1
        return IntervalCatalog(self.p.sorted(data.size), data, children, routes, height % self.retained_every == 0)


class AcceleratedSuite(SummarySuite):
    def __init__(self, original, retained_every=1, seed=None, sample_stride=None, **geometry):
        super().__init__(original, **geometry)
        self.retained_every, self.private_seed, self.sample_stride = retained_every, seed, sample_stride

    def make_serving_index(self):
        return AcceleratedTape(self.rank, self.retained_every, self.private_seed, self.sample_stride)
