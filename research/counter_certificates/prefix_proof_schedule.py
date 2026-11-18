"""Online interval scheduling for source proofs and two flat aggregation layers."""

from dataclasses import dataclass
from enum import Enum


class Layer(Enum):
    SOURCE = 1
    BLOCKS = 2
    PREFIX = 3


@dataclass(frozen=True)
class Span:
    layer: Layer
    start: int
    stop: int


@dataclass(frozen=True)
class Piece:
    span: Span
    proof: object


def _lowbit(value):
    if type(value) is not int or value < 1:
        raise ValueError("expected a positive endpoint")
    return value & -value


def _peak_ends(size):
    """Right endpoints of the disjoint binary prefix cover, in source order."""
    ends = []
    while size:
        ends.append(size)
        size -= _lowbit(size)
    return reversed(ends)


class Profile:
    def __init__(self, block):
        if type(block) is not int or block < 1 or block & (block-1):
            raise ValueError("expected a power-of-two block size")
        self.block = block

    def source(self, end):
        return Span(Layer.SOURCE, end-min(self.block, _lowbit(end)), end)

    def block_peak(self, count):
        end = count*self.block
        width = _lowbit(count)
        if width == 1:
            return self.source(end)
        return Span(Layer.BLOCKS, end-width*self.block, end)

    def boundary(self, count):
        if _lowbit(count) != count:
            return Span(Layer.PREFIX, 0, count*self.block)
        return self.block_peak(count)

    def cover(self, stop):
        if type(stop) is not int or stop < 0:
            raise ValueError("invalid prefix length")
        blocks, tail = divmod(stop, self.block)
        if blocks:
            yield self.boundary(blocks)
        for end in _peak_ends(tail):
            yield self.source(blocks*self.block+end)

    def children(self, span):
        """Derive the only permitted job/arity for this span, independently of its proof."""
        if (type(span) is not Span or type(span.start) is not int or type(span.stop) is not int
                or not 0 <= span.start < span.stop):
            raise ValueError("invalid interval")
        if span.layer is Layer.SOURCE and span == self.source(span.stop):
            return
        blocks, tail = divmod(span.stop, self.block)
        if tail or not blocks:
            raise ValueError("incomplete block boundary")
        if span.layer is Layer.BLOCKS and span == self.block_peak(blocks):
            for end in range(span.start+self.block, span.stop+1, self.block):
                yield self.source(end)
        elif span.layer is Layer.PREFIX and span == self.boundary(blocks):
            for end in _peak_ends(blocks):
                yield self.block_peak(end)
        else:
            raise ValueError("invalid job for this profile")


class PrefixArchive:
    """Callbacks prove exact spans. Archive mutation happens after all jobs of a tick succeed."""

    def __init__(self, profile, source, aggregate):
        self.profile = profile
        self.source = source
        self.aggregate = aggregate
        self.locals = []
        self.boundaries = []
        self.peaks = []

    def advance(self):
        end = len(self.locals)+1
        span = self.profile.source(end)
        local = Piece(span, self.source(span))
        blocks, tail = divmod(end, self.profile.block)
        if tail:
            self.locals.append(local)
            return

        target = self.profile.block_peak(blocks)
        peak = local
        if target.layer is Layer.BLOCKS:
            children = tuple(local if child.stop == end else self.locals[child.stop-1]
                             for child in self.profile.children(target))
            peak = Piece(target, self.aggregate(target, children))
        peaks = [piece for piece in self.peaks if piece.span.stop <= target.start]
        peaks.append(peak)
        boundary = peak
        if len(peaks) > 1:
            cap = self.profile.boundary(blocks)
            boundary = Piece(cap, self.aggregate(cap, tuple(peaks)))
        self.locals.append(local)
        self.boundaries.append(boundary)
        self.peaks = peaks

    def open(self, stop):
        if type(stop) is not int or not 0 <= stop <= len(self.locals):
            raise ValueError("unavailable prefix")
        result = []
        for span in self.profile.cover(stop):
            if span.start == 0 and span.stop % self.profile.block == 0:
                result.append(self.boundaries[span.stop//self.profile.block-1])
            else:
                result.append(self.locals[span.stop-1])
        return tuple(result)
