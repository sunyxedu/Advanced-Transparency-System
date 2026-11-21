"""Minimum direct certification work when an original prefix may use a later seal."""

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
