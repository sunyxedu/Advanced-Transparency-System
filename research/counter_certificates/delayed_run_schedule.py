"""Public interval geometry and bounded background work for historical row commitments."""

from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    height: int

    @property
    def width(self):
        return 1 << self.height

    @property
    def slot(self):
        return 4 * self.height + ((self.start >> self.height) % 4)

    def halves(self):
        return Span(self.start, self.height-1), Span(self.start + self.width//2, self.height-1)


def promotion(t, degree):
    """At most one nonsingleton interval becomes visible on this child arrival."""
    width = 2 * (t & -t)
    end = t - width // 2
    if width <= degree and end >= width:
        return Span(end - width, width.bit_length()-1)
    return None


def locate(t, degree, index):
    require(0 <= index < t <= degree, "invalid child in ready cover")
    distance = t - 1 - index
    if distance:
        h = min((2 * distance).bit_length()-1, degree.bit_length()-1)
        for exponent in range(h, max(0, h-3), -1):
            width = 1 << exponent
            start = (index >> exponent) << exponent
            if start + width + width // 2 <= t:
                return Span(start, exponent)
    return Span(index, 0)


class Clock:
    def __init__(self, child_size, degree):
        require(child_size >= 1 and child_size.bit_count() == 1 and degree >= 2 and degree.bit_count() == 1,
                "invalid rank clock")
        self.m, self.b = child_size, degree
        self.h = degree.bit_length()-1
        self.header_size = 1 << (4 * (1+self.h)-1).bit_length()
        self.stride = 1 << ((child_size.bit_length()-1) // 2)
        self.slots = child_size // self.stride
        self.lane = self.header_size
        self.wheel = (self.h + 1) * self.lane

    def tickets(self, time):
        """Service the previous published state before a new arrival at the right endpoint."""
        require(time > 0 and time % self.stride == 0, "not a rank service time")
        children, local = divmod(time-1, self.m)
        slot = local // self.stride
        return children, range(slot * self.wheel // self.slots, (slot+1) * self.wheel // self.slots)

    def job(self, children, height):
        """Return a global child start while this size's job has time before its promotion."""
        group, t = divmod(children, self.b)
        width = 1 << height
        end = (t >> height) << height
        if end and t < end + width // 2 <= self.b:
            return group * self.b + end - width
        return None
