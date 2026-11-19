"""Schedule contiguous original log cuts against per-record release slots and deadlines."""

from collections import deque

from packed_digit_runs import require
from trace_publication import Plan, price, solve


def predecessor_floors(releases, deadlines):
    """For each 1-based endpoint t, return the first legal preceding cut."""
    pending = deque()
    floor = previous_release = 0
    for t, (release, deadline) in enumerate(zip(releases, deadlines, strict=True), 1):
        require(type(release) is int and type(deadline) is int and previous_release <= release <= deadline,
                "unavailable entry at its stated deadline")
        while pending and pending[0][0] < release:
            _, floor = pending.popleft()
        while pending and pending[-1][0] >= deadline:
            pending.pop()
        pending.append((deadline, t))
        previous_release = release
        yield floor


def optimal(events, weights, releases, deadlines, **costs):
    require(len(events) == len(releases) == len(deadlines), "missing record timing")
    bounds = predecessor_floors(releases, deadlines)
    capacity = max((t - f for t, f in enumerate(bounds, 1)), default=1)
    return solve(events, weights, capacity, floors=predecessor_floors(releases, deadlines), **costs)


class Publisher:
    """Process all arrivals for a slot before closing the slot's timer."""

    def __init__(self):
        self.count = 0
        self.last_release = 0
        self.closed_through = -1
        self.timer = None

    def through(self, slot):
        require(type(slot) is int and slot >= self.closed_through, "clock moved backwards")
        self.closed_through = slot
        if self.timer is not None and self.timer <= slot:
            result = self.count, self.timer
            self.timer = None
            return result

    def add(self, release, deadline):
        require(type(release) is int and type(deadline) is int and self.last_release <= release <= deadline
                and release > self.closed_through, "late or infeasible record")
        cut = self.through(release - 1)
        self.count += 1
        self.last_release = release
        self.timer = deadline if self.timer is None else min(self.timer, deadline)
        return cut


def online_cuts(rows):
    """Replay the online scheduler, including its last pending timer."""
    publisher = Publisher()
    for release, deadline in rows:
        cut = publisher.add(release, deadline)
        if cut is not None:
            yield cut
    if publisher.timer is not None:
        yield publisher.through(publisher.timer)


def online(events, weights, releases, deadlines, **costs):
    cuts = tuple(t for t, _ in online_cuts(zip(releases, deadlines, strict=True)))
    return Plan(price(events, weights, cuts, **costs), cuts)
