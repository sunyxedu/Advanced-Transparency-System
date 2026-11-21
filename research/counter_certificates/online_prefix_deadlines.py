"""Schedule direct prefix certificates with deadlines revealed as records arrive."""

from dataclasses import dataclass

from prefix_compaction_cost import BalancedRentOrBuy


@dataclass(frozen=True, slots=True)
class Release:
    batch_start: int
    batch_stop: int
    first_group: int
    last_group: int
    work: int

    def groups(self):
        """Return all original group numbers whose members this certificate checks."""
        return range(self.first_group, self.last_group + 1, 2)


class OnlinePrefixDeadlines:
    """Use at most twice the offline reader budget, with no prior horizon or weight schedule."""

    def __init__(self, slots):
        self.lanes = (BalancedRentOrBuy(slots), BalancedRentOrBuy(slots))
        self.arrived = 0
        self.sealed = 0
        self.group = 0
        self.weight = 0
        self.deadline = None
        self.closed = False

    def append(self, weight, deadline):
        """Announce one positive-weight original batch. Its deadline counts original arrivals."""
        if self.closed:
            raise ValueError("the original source has already closed")
        if type(weight) is not int or weight <= 0:
            raise ValueError("expected a positive integral batch weight")
        if type(deadline) is not int or deadline <= self.arrived:
            raise ValueError("deadline predates the arriving cut")
        self.arrived += 1
        self.weight += weight
        self.deadline = deadline if self.deadline is None else min(self.deadline, deadline)
        if self.deadline == self.arrived:
            return self._release()
        return None

    def finish(self):
        """Serve the final original cut, including a partial group, when the source closes."""
        self.closed = True
        if self.sealed < self.arrived:
            return self._release()
        return None

    def _release(self):
        lane = self.group % 2
        first, work = self.lanes[lane].append(self.weight)
        release = Release(self.sealed, self.arrived, 2 * first + lane, self.group, work)
        self.sealed = self.arrived
        self.group += 1
        self.weight = 0
        self.deadline = None
        return release
