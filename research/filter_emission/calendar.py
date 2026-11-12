"""Finite filter-object calendar and abstract certificate-work clock.

These models emit labels and count work. They implement no filter payloads,
hash trees, signatures, quorum transport, or durable recovery. A full log
must prepare each interval's objects before its declared release and choose
max_level to cover its admitted source horizon.
"""

from dataclasses import dataclass, field
from heapq import heappop, heappush


FILTER_FACTOR = 32
FILTER_SLOTS = 36


def _integer(value: int, minimum: int, name: str) -> None:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer at least {minimum}")


def _power_of_two(value: int, name: str) -> None:
    _integer(value, 1, name)
    if value & (value - 1):
        raise ValueError(f"{name} must be a power of two")


@dataclass(frozen=True)
class Emission:
    ordinal: int
    row_cut: int
    kind: str
    start: int
    span: int
    block: int | None = None

    @property
    def label(self) -> tuple:
        return self.kind, self.start, self.span, self.block


@dataclass(order=True)
class _Job:
    deadline: int
    start: int
    span: int
    blocks: int = field(compare=False)
    cursor: int = field(default=0, compare=False)


class DeadlineMiss(RuntimeError):
    def __init__(self, cut: int, deadline: int):
        self.cut = cut
        self.deadline = deadline
        super().__init__(f"unfinished emission job at cut {cut}, due {deadline}")


class EmissionCalendar:
    """One Token per row, then a bounded number of EDF interval objects.

    Interval [a,a+m) releases at cut a+3m and must finish by a+4m.
    A step services the period (rows, rows+1]. Stops do no implicit work.
    A smaller slots value is allowed solely to exercise infeasible schedules.
    """

    def __init__(self, max_level: int, beta: int, slots: int = FILTER_SLOTS):
        _integer(max_level, 0, "max_level")
        _power_of_two(beta, "beta")
        _integer(slots, 0, "slots")
        if beta < max_level + 1:
            raise ValueError("beta must cover the number of interval levels")
        self.max_level = max_level
        self.beta = beta
        self.slots = slots
        self.rows = 0
        self.objects = 0
        self.failed = False
        self._jobs: list[_Job] = []

    def state(self) -> tuple:
        return (
            self.rows,
            self.objects,
            self.failed,
            tuple((j.deadline, j.start, j.span, j.blocks, j.cursor)
                  for j in sorted(self._jobs)),
        )

    def _emit(self, kind: str, start: int, span: int,
              block: int | None = None) -> Emission:
        item = Emission(self.objects, self.rows + 1, kind, start, span, block)
        self.objects += 1
        return item

    def step(self) -> tuple[Emission, ...]:
        if self.failed:
            raise RuntimeError("calendar stopped after a missed deadline")
        cut = self.rows
        for level in range(self.max_level + 1):
            span = 1 << level
            if 3 * span > cut:
                break
            if cut % span == 0:
                blocks = (FILTER_FACTOR * span + self.beta - 1) // self.beta
                heappush(self._jobs, _Job(cut + span, cut - 3 * span,
                                         span, blocks))

        emitted = [self._emit("token", cut, 1)]
        for _ in range(self.slots):
            if not self._jobs:
                break
            job = heappop(self._jobs)
            if job.cursor == 0:
                emitted.append(self._emit("descriptor", job.start, job.span))
            else:
                emitted.append(self._emit("block", job.start, job.span,
                                          job.cursor - 1))
            job.cursor += 1
            if job.cursor <= job.blocks:
                heappush(self._jobs, job)

        self.rows += 1
        if self._jobs and self._jobs[0].deadline <= self.rows:
            self.failed = True
            raise DeadlineMiss(self.rows, self._jobs[0].deadline)
        return tuple(emitted)


@dataclass(frozen=True)
class WorkDecision:
    """A scheduled job has spent its budget; this is NOT a signature."""

    block: int
    eligible_at: int
    work_spent: int


class BlockWorkClock:
    """Spend a bounded abstract job budget over the next B emitted objects.

    A real job can produce success or failure. This clock only checks service
    and public eligibility, which is unchanged by early local completion.
    """

    def __init__(self, block_size: int, job_work: int):
        _power_of_two(block_size, "block_size")
        _integer(job_work, 0, "job_work")
        self.block_size = block_size
        self.job_work = job_work
        self.quantum = (job_work + block_size - 1) // block_size
        self.objects = 0
        self.total_work = 0
        self._active: tuple[int, int, int] | None = None

    def state(self) -> tuple:
        return self.objects, self.total_work, self._active

    def advance(self) -> tuple[int, WorkDecision | None]:
        used = 0
        if self._active is not None:
            block, deadline, remaining = self._active
            used = min(remaining, self.quantum)
            self._active = block, deadline, remaining - used
        self.objects += 1
        self.total_work += used

        decision = None
        if self._active is not None and self._active[1] == self.objects:
            block, deadline, remaining = self._active
            if remaining:
                raise AssertionError("bounded work did not finish by eligibility")
            decision = WorkDecision(block, deadline, self.job_work)
            self._active = None

        if self.objects % self.block_size == 0:
            if self._active is not None:
                raise AssertionError("overlapping completed-block jobs")
            block = self.objects // self.block_size - 1
            self._active = block, self.objects + self.block_size, self.job_work
        return used, decision

    def eligible(self, ordinal: int, original_count: int) -> bool:
        _integer(ordinal, 0, "ordinal")
        _integer(original_count, 1, "original_count")
        if ordinal >= original_count or original_count > self.objects:
            raise ValueError("ordinal/cut outside the retained object prefix")
        block = ordinal // self.block_size
        return (block + 2) * self.block_size <= original_count
