"""Generate one-label histories with a prescribed FIFO residual on a cold read."""

from dataclasses import dataclass

import check_selective_raw as raw
from demand_snapshot import LastRows, ReplaySuite


def power_of_two(n):
    return type(n) is int and n > 0 and n & (n - 1) == 0


@dataclass(frozen=True)
class Geometry:
    slots: int
    degree: int
    threshold: int
    batch: int

    def __post_init__(self):
        if not all(power_of_two(x) for x in (self.slots, self.degree, self.batch)):
            raise ValueError("slot count, degree and batch must be powers of two")
        if self.degree < 2 or type(self.threshold) is not int or self.threshold < self.degree:
            raise ValueError("invalid FIFO profile")
        if not self.levels:
            raise ValueError("the quiet quarter must contain a buffer and both filler pools")

    @property
    def key(self):
        return self.slots // 4

    @property
    def height(self):
        bits = self.degree.bit_length() - 1
        return ((self.slots - 1).bit_length() + bits - 1) // bits

    @property
    def levels(self):
        return tuple(j for j in range(1, self.height)
                     if self.degree**(j - 1) >= 2 * self.batch
                     and self.degree**j >= self.threshold
                     and self.degree**(j + 1) <= self.key)

    def drain(self, start):
        batch = tuple(range(start, start + self.batch))
        batches = (self.height + 1) * self.threshold // self.batch + 1
        for _ in range(batches):
            yield batch

    def shape(self, prefill):
        """Plan from admitted source slots alone, without examining the FIFO."""
        spans = [self.degree**j for j in self.levels]
        totals = [0] * len(spans)

        def count(slots):
            for slot in slots:
                for i, span in enumerate(spans):
                    totals[i] += self.key <= slot < self.key + span

        def drain(start):
            for batch in self.drain(start):
                count(batch)
                yield batch

        count(prefill)
        yield from drain(self.key + 1)
        for i, span in enumerate(spans):
            needed = (self.threshold // 2 - totals[i]) % self.threshold
            inside = self.key + span // self.degree
            outside = self.key + span
            while needed:
                take = min(needed, self.batch)
                batch = tuple(range(inside, inside + take))
                batch += tuple(range(outside, outside + self.batch - take))
                count(batch)
                yield batch
                needed -= take
            yield from drain(outside)

    def sweep(self):
        size = self.slots // 2
        bits = size.bit_length() - 1
        for first in range(0, size, self.batch):
            yield tuple(size + int(f"{i:0{bits}b}"[::-1], 2)
                        for i in range(first, first + self.batch))

    def introduce(self):
        for first in range(2, self.slots, self.batch):
            yield tuple(range(first, min(self.slots, first + self.batch)))


def label(slot):
    return b"cold-fifo/" + slot.to_bytes(max(1, (slot.bit_length() + 7) // 8), "big")


def record(slot):
    return raw.encode_record([label(slot)], b"value")


class ObservedRows(LastRows):
    def __init__(self):
        super().__init__()
        self.batch = []

    def assign(self, slot):
        self.batch.append((slot, self.rows))
        super().assign(slot)


class TraceSuite(ReplaySuite):
    def make_replay_index(self):
        return ObservedRows()


class SourceTrace:
    """Replay genuine records and return (slot, canonical row ordinal) pairs."""

    def __init__(self, original):
        self.replay = raw.Replay(TraceSuite(original, 157), raw.decode_labels)

    def admit(self, keys, coalesce):
        for slot in keys:
            self.replay.append(record(slot))
        rows = self.replay.index.batch
        self.replay.index.batch = []
        if coalesce:
            # Slot order is valid for fresh allocations too. A slot's final
            # canonical ordinal can differ from its position in this batch.
            return sorted(dict(rows).items())
        return rows
