"""Exact local opening work for immediate prefixes with a bounded number of groups."""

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


def uniform_schedule(count, slots):
    """Return the start (inclusive) of the one group created at each publication."""
    _check_budget(count, slots)
    starts = [0]*count
    todo = [(0, count, slots)]
    while todo:
        lo, hi, free = todo.pop()
        length = hi-lo
        if not length:
            continue
        if length <= free:
            for i in range(lo, hi):
                starts[i] = i
            continue
        if free == 1:
            for i in range(lo, hi):
                starts[i] = lo
            continue
        d = _left_limit(length, free)
        # Reserve every shallower path on the right before assigning ties to the left.
        left = min(_capacity(d-1, free), length-1-_capacity(d-1, free-1))
        root = lo+left
        starts[root] = lo
        todo.extend(((lo, root, free), (root+1, hi, free-1)))
    return tuple(starts)


def weighted_optimum(weights, slots):
    """Offline interval dynamic program for positive integral work and its attaining schedule."""
    weights = tuple(weights)
    count = len(weights)
    _check_budget(count, slots)
    if any(type(w) is not int or w < 1 for w in weights):
        raise ValueError("empty or invalid block work")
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
    weights, starts = tuple(weights), tuple(starts)
    _check_budget(len(weights), slots)
    stack = []
    work = peak = 0
    for i, (weight, lo) in enumerate(zip(weights, starts, strict=True)):
        if type(weight) is not int or weight < 1 or type(lo) is not int or not 0 <= lo <= i:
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
