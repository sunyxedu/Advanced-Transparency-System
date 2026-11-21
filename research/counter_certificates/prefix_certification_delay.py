"""Minimum direct certification work when an original prefix may use a later seal."""

from itertools import accumulate

from prefix_compaction_cost import uniform_cost, uniform_schedule


def _check(count, slots, delay):
    if type(count) is not int or count < 0:
        raise ValueError("expected a nonnegative number of original cuts")
    if type(slots) is not int or slots < 1:
        raise ValueError("expected a positive certificate budget per request")
    if type(delay) is not int or delay < 0:
        raise ValueError("expected a nonnegative delay in original cuts")


def delayed_cost(count, slots, delay):
    """Count all directly checked unit incidences, admitting arbitrarily overlapping proofs."""
    _check(count, slots, delay)
    width = delay + 1
    complete, remaining = divmod(count, width)
    full_price = uniform_cost(complete, slots)
    if not remaining:
        return width * full_price
    next_price = uniform_cost(complete + 1, slots)
    return width * full_price + remaining * (next_price - full_price)


def certificate_intervals(count, slots, delay):
    """Return attaining [start, stop) jobs in release order. Each becomes available at stop."""
    _check(count, slots, delay)
    width = delay + 1
    complete, remaining = divmod(count, width)
    groups = complete + int(remaining > 0)
    starts = uniform_schedule(groups, slots)
    widths = [width] * groups
    if remaining:
        # A short group saves the most work wherever it has the most memberships.
        difference = [0] * (groups + 1)
        for end, start in enumerate(starts, 1):
            difference[start] += 1
            difference[end] -= 1
        most, short, active = 0, 0, 0
        for group in range(groups):
            active += difference[group]
            if active > most:
                most, short = active, group
        widths[short] = remaining

    boundaries = [0]
    for length in widths:
        boundaries.append(boundaries[-1] + length)
    return tuple((boundaries[start], boundaries[end]) for end, start in enumerate(starts, 1))


def weighted_deadlines(weights, slots, deadlines):
    """Optimize a known trace. Deadlines count how many original batches may have arrived."""
    weights, due = tuple(weights), list(deadlines)
    count = len(weights)
    _check(count, slots, 0)
    if len(due) != count or any(type(w) is not int or w < 0 for w in weights):
        raise ValueError("expected one nonnegative integral weight and one deadline per cut")
    if any(type(t) is not int or not i <= t <= count for i, t in enumerate(due, 1)):
        raise ValueError("deadline outside the original cut and final horizon")
    for i in range(count - 2, -1, -1):
        due[i] = min(due[i], due[i + 1])

    # The earliest outstanding deadline gives a disjoint group that can serve all its cuts.
    disjoint = []
    start = 0
    while start < count:
        stop = due[start]
        disjoint.append((start, stop))
        start = stop
    if len(disjoint) <= slots:
        return sum(weights), tuple(disjoint)

    prefix = (0, *accumulate(weights))
    first = [0] * (count + 1)
    request = 0
    for stop in range(1, count + 1):
        while due[request] < stop:
            request += 1
        first[stop] = request

    if slots == 1:
        jobs = []
        cost = 0
        stop = count
        while stop:
            jobs.append((0, stop))
            cost += prefix[stop]
            stop = first[stop]
        return cost, tuple(reversed(jobs))

    decisions = {}
    previous = {}
    for free in range(1, slots + 1):
        current = {(i, i): 0 for i in range(count + 1)}
        for length in range(1, count + 1):
            for lo in range(count + 1 - length):
                hi = lo + length
                # Rechecking through hi leaves no suffix needing an additional reference.
                best = current[lo, max(lo, first[hi])] + prefix[hi] - prefix[lo]
                pivot = hi
                if free > 1:
                    for stop in range(lo + 1, hi):
                        price = (current[lo, max(lo, first[stop])] + prefix[stop] - prefix[lo]
                                 + previous[stop, hi])
                        if price < best:
                            best, pivot = price, stop
                current[lo, hi] = best
                decisions[lo, hi, free] = pivot
        previous = current

    job_at = [None] * (count + 1)
    todo = [(0, count, slots)]
    while todo:
        lo, hi, free = todo.pop()
        stop = decisions[lo, hi, free]
        job_at[stop] = (lo, stop)
        if lo < first[stop]:
            todo.append((lo, first[stop], free))
        if stop < hi:
            todo.append((stop, hi, free - 1))
    return previous[0, count], tuple(job for job in job_at if job is not None)
