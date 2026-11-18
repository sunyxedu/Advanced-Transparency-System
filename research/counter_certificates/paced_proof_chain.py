"""Deadline calendar for source, local, whole-block, and prefix proofs with bounded fan-in depth."""

from dataclasses import dataclass

from once_certified_prefix import Stage
from packed_digit_runs import require
from prefix_proof_schedule import Profile, _lowbit, _peak_ends


@dataclass(frozen=True)
class Job:
    stage: Stage
    start: int
    stop: int
    release: int
    due: int

    def quota(self, work):
        require(type(work) is int and work >= 0, 'nonnegative indivisible operations')
        window = self.due - self.release + 1
        return (work+window-1)//window


class Calendar:
    def __init__(self, block):
        self.block = Profile(block).block

    def job(self, stage, end, width):
        require(type(end) is int and type(width) is int and 0 < width <= end, 'proof interval')
        start = end-width
        if stage is Stage.PREFIX:
            require(start == 0 and end % self.block == 0, 'prefix of complete blocks')
            return Job(stage, 0, end, end+2*self.block+1, end+3*self.block)
        require(width & (width-1) == 0 and end % width == 0, 'aligned dyadic job')
        if stage is Stage.STEP or (stage is Stage.LOCAL and width == 1):
            require(width == 1, 'singleton source')
            return Job(stage, start, end, end, end)
        if stage is Stage.LOCAL:
            require(width <= self.block, 'local job too large')
            return Job(stage, start, end, end+1, end+width)
        require(stage is Stage.BLOCKS and width >= self.block, 'middle interval')
        return Job(stage, start, end, end+self.block+1, end+self.block+width)

    def active(self, tick):
        require(type(tick) is int and tick > 0, 'positive tick')
        yield self.job(Stage.STEP, tick, 1)
        yield self.job(Stage.LOCAL, tick, 1)
        width = 2
        while width <= self.block and width < tick:
            end = ((tick-1)//width)*width
            yield self.job(Stage.LOCAL, end, width)
            width *= 2
        width = self.block
        while width+self.block < tick:
            end = ((tick-self.block-1)//width)*width
            yield self.job(Stage.BLOCKS, end, width)
            width *= 2
        blocks = (tick-1)//self.block - 2
        if blocks > 0:
            end = blocks*self.block
            yield self.job(Stage.PREFIX, end, end)

    def _ready(self, stage, base, units, scale, tick):
        """Visit only the canonical peaks and their nonready ancestors."""
        for end in _peak_ends(units):
            stack = [(base+end*scale, _lowbit(end)*scale)]
            while stack:
                stop, width = stack.pop()
                job = self.job(stage, stop, width)
                if job.due <= tick:
                    yield job
                else:
                    require(width > scale, 'no available proof at requested cut')
                    half = width//2
                    stack.extend(((stop, half), (stop-half, half)))

    def children(self, job):
        """Generate large input lists on demand so opening a job need not copy its inputs."""
        if job.stage is Stage.STEP:
            return
        if job.stage is Stage.PREFIX:
            yield from self._ready(Stage.BLOCKS, 0, job.stop//self.block,
                                   self.block, job.release-1)
        else:
            step = 1 if job.stage is Stage.LOCAL else self.block
            stage = Stage.STEP if job.stage is Stage.LOCAL else Stage.LOCAL
            for stop in range(job.start+step, job.stop+1, step):
                yield self.job(stage, stop, step)

    def open(self, tick):
        require(type(tick) is int and tick >= 0, 'original source cut')
        high = max(0, tick//self.block-3)*self.block
        if high:
            yield self.job(Stage.PREFIX, high, high)
        for base in range(high, tick, self.block):
            yield from self._ready(Stage.LOCAL, base, min(self.block, tick-base), 1, tick)
