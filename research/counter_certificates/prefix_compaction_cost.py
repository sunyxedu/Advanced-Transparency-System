"""Exact local opening work for immediate prefixes with a bounded number of groups."""

from dataclasses import dataclass
from math import comb


def _capacity(left_turns, slots):
    if left_turns < 0 or slots == 0:
        return 0
    return comb(left_turns+slots+1, left_turns+1)-1


def _left_limit(count, slots):
    if slots >= count:
        return 0
    high = 1
    while _capacity(high, slots) < count:
        high *= 2
    low = 0
    while high-low > 1:
        middle = (high+low)//2
        if _capacity(middle, slots) < count:
            low = middle
        else:
            high = middle
    return high


def _check_budget(count, slots):
    if type(count) is not int or count < 0 or type(slots) is not int or slots < 1:
        raise ValueError("expected a nonnegative block count and a positive group budget")


def uniform_cost(count, slots):
    """Minimum total number of local checks over every feasible schedule."""
    _check_budget(count, slots)
    d = _left_limit(count, slots)
    return (d+1)*(count+1)-comb(d+slots+1, d)


def iter_uniform_schedule(count, slots):
    """Yield one optimal start per publication for a known horizon with equal local weights."""
    _check_budget(count, slots)
    if count <= slots:
        yield from range(count)
        return
    d = _left_limit(count, slots)
    # C(d,j)+1 splits into the child binomials by Pascal's identity.
    todo = [(0, count, slots, d, _capacity(d,slots)+1)]
    while todo:
        lo, length, free, left_limit, paths = todo.pop()
        if length == 1:
            yield lo
            continue
        if free == 1:
            for _ in range(length):
                yield lo
            continue
        if length <= free:
            yield from range(lo,lo+length)
            continue
        denom = left_limit+free+1
        left_paths = paths*(left_limit+1)//denom
        right_paths = paths-left_paths
        right_floor = left_paths*free//(denom-1)-1
        # Reserve every shallower path on the right before assigning ties to the left.
        left = min(left_paths-1,length-1-right_floor)
        right = length-1-left
        if right:
            todo.append((lo+left+1,right,free-1,left_limit,right_paths))
        todo.append((lo,1,free,left_limit,paths))
        if left:
            todo.append((lo,left,free,left_limit-1,left_paths))


def uniform_schedule(count, slots):
    """Materialize the inclusive starts for an offline reference."""
    return tuple(iter_uniform_schedule(count, slots))


def weighted_optimum(weights, slots):
    """Offline interval dynamic program for nonnegative integral prices and its attaining schedule."""
    weights = tuple(weights)
    count = len(weights)
    _check_budget(count, slots)
    if any(type(w) is not int or w < 0 for w in weights):
        raise ValueError("invalid original block price")
    prefix = [0]
    for w in weights:
        prefix.append(prefix[-1]+w)

    if slots >= count:
        return prefix[-1], tuple(range(count))
    if slots == 1:
        return sum(prefix), (0,)*count
    cuts = {}
    previous = {}
    for free in range(1, slots+1):
        costs = {(i,i): 0 for i in range(count+1)}
        for length in range(1, count+1):
            for lo in range(count+1-length):
                hi = lo+length
                if length <= free:
                    costs[lo,hi] = prefix[hi]-prefix[lo]
                    continue
                # Taking the final block as root is feasible with any positive budget.
                best, chosen = costs[lo,hi-1]+prefix[hi]-prefix[lo], hi-1
                if free > 1:
                    for root in range(lo, hi-1):
                        work = costs[lo,root]+prefix[root+1]-prefix[lo]+previous[root+1,hi]
                        if work < best:
                            best, chosen = work, root
                costs[lo,hi] = best
                cuts[free,lo,hi] = chosen
        previous = costs

    schedule = list(range(count))
    todo = [(0, count, slots)]
    while todo:
        lo, hi, free = todo.pop()
        if hi-lo > free:
            root = cuts[free,lo,hi]
            schedule[root] = lo
            todo.extend(((lo, root, free), (root+1, hi, free-1)))
    return previous[0,count], tuple(schedule)


def evaluate(weights, starts, slots):
    """Replay the declared suffix jobs, enforcing coverage and the reader budget at every cut."""
    _check_budget(0, slots)
    stack = []
    work = peak = 0
    for i, (weight, lo) in enumerate(zip(weights, starts, strict=True)):
        if type(weight) is not int or weight < 0 or type(lo) is not int or not 0 <= lo <= i:
            raise ValueError("invalid weighted suffix job")
        start = i
        while stack and stack[-1][0] >= lo:
            start, old = stack.pop()
            weight += old
        if start != lo:
            raise ValueError("split a group certified at an earlier cut")
        stack.append((lo,weight))
        if len(stack) > slots:
            raise ValueError("too many published group headers")
        peak = max(peak, len(stack))
        work += weight
    return work, peak


@dataclass(slots=True)
class Phase:
    start: int
    prior_mass: int
    rent: int = 0


class BalancedRentOrBuy:
    """Online bounded Bigtable compaction (Mathieu et al., Theorem 1), in opening-work units."""

    def __init__(self, slots):
        _check_budget(0, slots)
        self.slots = slots
        self.total = 0
        self.count = 0
        self.phases = []

    def append(self, weight):
        if type(weight) is not int or weight < 1:
            raise ValueError("expected positive local work")
        if len(self.phases) < self.slots:
            self.phases.append(Phase(self.count,self.total))
        self.total += weight
        self.count += 1
        deepest = self.phases[-1]
        start, cost = deepest.start, self.total-deepest.prior_mass
        for level in reversed(range(len(self.phases)-1)):
            phase = self.phases[level]
            phase.rent += cost
            available = self.slots-level
            total = self.total-phase.prior_mass
            if phase.rent >= (available-1)*total:
                start, cost = phase.start, total
                phase.rent = 0
                del self.phases[level+1:]
        return start, cost
