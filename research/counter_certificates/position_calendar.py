"""Disjoint microstep slots for producing immutable positional path certificates."""

from bisect import bisect_right
from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Work:
    height: int
    peak: int
    block: int
    step: int


class Calendar:
    def __init__(self, lower, costs):
        """costs[i] fully prices one link to a peak of height lower + 2 + i."""
        require(type(lower) is int and lower >= 0, "invalid bottom height")
        self.lower = lower
        self.frame = 1 << lower
        self.costs = tuple(costs)
        self.ends = []
        end = 1
        for cost in self.costs:
            require(type(cost) is int and cost > 0, "invalid jump work bound")
            end += 4 * cost
            self.ends.append(end)
        require(not self.ends or end < self.frame, "jump slots exceed one frame")

    def at(self, tick):
        require(type(tick) is int and tick > 0, "invalid local clock")
        residue = tick % self.frame
        if residue == 0:
            return None
        slot = bisect_right(self.ends, residue)
        if slot == len(self.ends):
            return None
        height = self.lower + 2 + slot
        width = 1 << height
        phase = tick % width
        end = tick - phase
        if end < width or not width // 4 <= phase < width // 2:
            return None
        start = self.ends[slot - 1] if slot else 1
        lane, step = divmod(residue - start, self.costs[slot])
        block = 4 * ((phase - width // 4) // self.frame) + lane
        return Work(height, end // width - 1, block, step)
