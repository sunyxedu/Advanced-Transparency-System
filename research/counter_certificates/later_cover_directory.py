"""Use the next authorized cumulative boundary to answer earlier original posting windows."""

from bisect import bisect_left

from block_lifetime_directory import Publisher
from packed_digit_runs import require


class Boundary(Publisher):
    def __init__(self, window):
        super().__init__(window)
        self.ends = [0]

    def flush(self):
        if not self.pending:
            return
        first = len(self.roots)
        last = self.clock
        final = {}
        for frame in self.pending:
            final.update(frame)
        full, outer, local, (root,) = self.plan([final])
        require(local is None, 'boundary has an intermediate history')
        self.install((full, outer, local, [root] * len(self.pending)))
        for key, row in final.items():
            versions = self.observations[key]
            cut = bisect_left(versions, first, key=lambda pair: pair[0])
            versions[cut:] = [(last, row)]
        self.sealed.update(final)
        self.ends.append(last)
        self.pending.clear()

    def covered_at(self, epoch):
        require(type(epoch) is int and 0 <= epoch <= self.ends[-1], 'unavailable covering boundary')
        return self.ends[bisect_left(self.ends, epoch)]
