"""Compress a mature block prefix while the calendar keeps the newest records verifiable."""

from dataclasses import dataclass

from quasilinear_intervals import Calendar, ceil_log


@dataclass(frozen=True)
class Prefix:
    end: int
    release: int
    due: int


class CappedCalendar:
    def __init__(self, horizon, depth, alpha=1, beta=1):
        if depth < 2:
            raise ValueError('use at least two interval layers for the capped calendar')
        self.base = Calendar(horizon, depth, alpha, beta)
        scales = self.base.scales
        self.depth = scales[-1].depth
        self.bottom = next((i-1 for i, s in enumerate(scales) if s.depth == self.depth), len(scales)-1)
        if self.depth == 1:
            self.bottom = len(scales)-1
        self.block = scales[self.bottom].width
        # A binary aligned cover has <= one canonical piece per height plus
        # at most depth refinements per height at the selected release time.
        heights = len(scales)-self.bottom
        pieces = (self.depth+1)*heights+1
        self.visit_limit = 2*pieces+heights+1
        self.alpha, self.beta = alpha, beta
        self.input_limit = pieces * max(self.check_cost(s.inputs) for s in scales[self.bottom:])
        work = self.visit_limit+1+self.prove_cost(self.input_limit)
        self.quota = (work+self.block-1)//self.block

    def check_cost(self, inputs):
        return (1+ceil_log(inputs))**self.beta

    def prove_cost(self, inputs):
        return inputs*(1+ceil_log(inputs))**self.alpha

    def _prefix(self, end):
        return Prefix(end, end+self.depth*self.block+1, end+(self.depth+1)*self.block)

    def active(self, tick):
        if type(tick) is not int or not 1 <= tick <= self.base.horizon:
            raise ValueError('tick outside horizon')
        end = ((tick-1)//self.block-self.depth)*self.block
        return self._prefix(end) if end > 0 else None

    def visits(self, prefix):
        if prefix != self._prefix(prefix.end) or prefix.end <= 0 or prefix.end % self.block:
            raise ValueError('prefix job does not belong to this calendar')
        return self.base.cover_visits(0, prefix.end, prefix.release-1, len(self.base.scales)-1, self.bottom)

    def packet(self, tick):
        if type(tick) is not int or not 0 <= tick <= self.base.horizon:
            raise ValueError('cut outside horizon')
        end = max(0, tick//self.block-self.depth-1)*self.block
        prefix = self._prefix(end) if end else None
        suffix = []
        for start in range(end, tick, self.block):
            visits = self.base.cover_visits(start, min(start+self.block, tick), tick, self.bottom, 0)
            suffix.extend(piece for piece in visits if piece is not None)
        return prefix, tuple(suffix)
