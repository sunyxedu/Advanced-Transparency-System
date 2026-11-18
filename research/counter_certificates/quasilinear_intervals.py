"""Causal, fixed-depth interval receipts under a quasilinear arity charge."""

from dataclasses import dataclass
from fractions import Fraction


def ceil_log(n):
    return (n-1).bit_length()


def power_ceiling(n):
    return 1 << ceil_log(n)


@dataclass(frozen=True)
class Scale:
    width: int
    depth: int
    child_width: int  # zero means the job directly checks records
    inputs: int       # includes the modeled cost of checking each child
    work: int

    def ready(self, end):
        return end if self.width == 1 else end+self.depth*self.width


@dataclass(frozen=True)
class Interval:
    start: int
    end: int
    scale: Scale


@dataclass(frozen=True)
class Slice:
    interval: Interval
    offset: int
    units: int


def scales_for(horizon, depth, alpha, beta):
    if any(type(x) is not int for x in (horizon, depth, alpha, beta)) or min(horizon, depth, alpha) < 1 or beta < 0:
        raise ValueError('positive horizon, depth and prover exponent; nonnegative verifier exponent required')
    height = ceil_log(horizon)
    outer = [height]
    for _ in range(depth-1):
        if outer[-1] <= 1:
            break
        # Square-root cap gives several useful levels at small horizons. The
        # polylogarithmic threshold wins for all sufficiently large heights.
        outer.append(min(outer[-1]//2, ceil_log((1+outer[-1])**(alpha+beta+3))))
    boundaries = list(reversed(outer))
    radix_bits = 1 if depth == 1 else max(1, ceil_log(1+height)//2)
    result = []

    def add(exponent, level, child):
        width = 1 << exponent
        child_width = child.width if child else 0
        inputs = (width//child_width * (1+ceil_log(child.inputs))**beta) if child else width
        result.append(Scale(width, level, child_width, inputs, inputs*(1+ceil_log(inputs))**alpha))

    add(0, 1, None)
    exponent = 0
    while exponent < boundaries[0]:
        exponent = min(boundaries[0], exponent+radix_bits)
        add(exponent, 1, None)
    for level, last in enumerate(boundaries[1:], 2):
        child = result[-1]
        for exponent in range(ceil_log(child.width)+1, last+1):
            add(exponent, level, child)
    return tuple(result)


def reverse_bits(value, count):
    out = 0
    for _ in range(count):
        out = 2*out+(value & 1)
        value >>= 1
    return out


class Calendar:
    def __init__(self, horizon, depth, alpha=1, beta=1):
        self.scales = scales_for(horizon, depth, alpha, beta)
        self.horizon = horizon
        utilization = sum((Fraction(s.work, s.width) for s in self.scales[1:]), Fraction(0))
        self.quantum = max(1, -(-utilization.numerator//utilization.denominator))
        reservations = []
        for s in self.scales[1:]:
            slots = power_ceiling((s.work+self.quantum-1)//self.quantum)
            reservations.append((s.width//slots, s))
        self.period = max((p for p, _ in reservations), default=1)
        self.lanes = []
        cursor = 0
        for period, s in sorted(reservations, key=lambda reservation: reservation[0]):
            size = self.period//period
            assert cursor % size == 0
            lane, prefix = divmod(cursor, self.period)
            if lane == len(self.lanes):
                self.lanes.append([None]*self.period)
            residue = reverse_bits(prefix//size, ceil_log(period))
            for tick in range(residue, self.period, period):
                assert self.lanes[lane][tick] is None
                self.lanes[lane][tick] = (period, s)
            cursor += size
        assert len(self.lanes) <= 4

    def service(self, tick):
        if type(tick) is not int or not 1 <= tick <= self.horizon:
            raise ValueError('tick outside horizon')
        # Immediate receipts also cover a stream stopped at its newest record.
        yield Slice(Interval(tick-1, tick, self.scales[0]), 0, self.scales[0].work)
        slot = (tick-1) % self.period
        for lane in self.lanes:
            reservation = lane[slot]
            if reservation is None:
                continue
            period, s = reservation
            window, within = divmod(tick-1, s.width)
            end = (window-s.depth+1)*s.width
            offset = within//period*self.quantum
            if end >= s.width and offset < s.work:
                yield Slice(Interval(end-s.width, end, s), offset, min(self.quantum, s.work-offset))

    def cover(self, cut):
        """Consecutive receipts guaranteed ready at the instant of this cut."""
        if type(cut) is not int or not 0 <= cut <= self.horizon:
            raise ValueError('cut outside horizon')
        return tuple(item for item in self.cover_visits(0, cut, cut, len(self.scales)-1, 0) if item is not None)

    def cover_visits(self, base, end, tick, top, bottom):
        """Walk one aligned region. An internal visit yields None so a binary walk can pause there."""
        if base == end:
            return
        if not (base < end <= base+self.scales[top].width and base % self.scales[top].width == 0 and end <= tick):
            raise ValueError('invalid aligned cover region')
        pending = [(base, top)]
        while pending:
            start, level = pending.pop()
            s = self.scales[level]
            stop = start+s.width
            if stop <= end and s.ready(stop) <= tick:
                yield Interval(start, stop, s)
                continue
            if level <= bottom:
                raise ValueError('unavailable smallest receipt in requested cover')
            child = self.scales[level-1].width
            last = start + (min(end, stop)-1-start)//child*child
            pending.extend((i, level-1) for i in range(last, start-1, -child))
            yield None
