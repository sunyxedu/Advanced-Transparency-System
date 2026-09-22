"""Binary range lifetimes derived from physical coordinates, not tree scans.

This module does not provide addresses for every inner/outer bagging node.
"""
from dataclasses import dataclass


def delay(height):
    assert height >= 0
    return (1 << (height-1))-1 if height else 0


@dataclass(frozen=True)
class RangeState:
    start: int
    height: int
    last: int
    repeated: bool

    def coordinates(self):
        start, result = self.start, []
        heights = list(range(self.height, self.last-1, -1))
        if self.repeated:
            heights.append(self.last)
        for height in heights:
            result.append((start, height))
            start += 1 << height
        return tuple(result)

    def first_time(self):
        end = self.start+(1 << (self.height+1))
        if not self.repeated:
            end -= 1 << self.last
        return end+delay(self.last)


def anchor_lifetime(start, height):
    width = 1 << height
    assert start >= 0 and start % (4*width) == 0
    return start+width+delay(height), start+2*width+delay(height+1)


def state_at(n, height):
    """The unique live anchor of this height, or None. Integer work is charged."""
    width = 1 << height
    first = width+delay(height)
    if n < first:
        return None
    start = ((n-first)//(4*width))*(4*width)
    born, dies = anchor_lifetime(start, height)
    if not born <= n < dies:
        return None
    full_end = start+2*width
    if n < full_end:
        distance = full_end-n
        last = 0 if distance == 1 else 1+(distance-2).bit_length()
        return RangeState(start, height, last, False)
    return RangeState(start, height, (n-full_end+1).bit_length(), True)


def ranges(n):
    assert n > 0
    states = [state_at(n, h) for h in range(n.bit_length())]
    return tuple(sorted((x for x in states if x is not None), key=lambda x:x.start))
