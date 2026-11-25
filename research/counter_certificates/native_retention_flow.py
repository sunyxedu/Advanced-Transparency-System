"""Lexicographic unit interval retention, with an independently checkable integer flow dual."""

from itertools import accumulate
from operator import index

from lifetime_cache_frontier import cache_certificate, minimum_cache


def _integer(x):
    try:
        return index(x)
    except TypeError as error:
        raise ValueError("expected an integer") from error


def _problem(periods, budgets, weights):
    budgets = tuple(map(_integer, budgets))
    dates = len(budgets)
    if any(b < 0 for b in budgets):
        raise ValueError("negative omission budget")
    intervals = []
    active = [0] * (dates + 1)
    for a, b in periods:
        a, b = _integer(a), _integer(b)
        if not 0 <= a <= b < dates:
            raise ValueError("interval outside the publication calendar")
        intervals.append((a, b))
        active[a] += 1
        active[b + 1] -= 1
    weights = tuple(map(_integer, weights))
    if len(weights) != len(intervals) or any(w < 0 for w in weights):
        raise ValueError("each interval needs one nonnegative retention weight")
    # Replacing a budget by its actual population never excludes a cache.
    limits = tuple(min(b, load) for b, load in zip(budgets, accumulate(active)))
    return intervals, limits, weights


def _primal(intervals, limits, weights, retained):
    keep = tuple(map(_integer, retained))
    if len(keep) != len(intervals) or any(b not in (0, 1) for b in keep):
        raise ValueError("invalid retained mask")
    diff = [0] * (len(limits) + 1)
    value = 0
    for (a, b), w, present in zip(intervals, weights, keep):
        if present:
            value += w
        else:
            diff[a] += 1
            diff[b + 1] -= 1
    loads = list(accumulate(diff))[:-1]
    if any(n > cap for n, cap in zip(loads, limits)):
        raise ValueError("omitted intervals exceed the budget on a publication date")
    count = sum(keep)
    return dict(retained_count=count, omitted_count=len(keep) - count, retained_weight=value,
                omitted_weight=sum(weights) - value, missing_counts=loads)


def verify_primal(periods, budgets, weights, retained):
    """Independently check each date and return the two objectives, using exact integers."""
    return _primal(*_problem(periods, budgets, weights), retained)


def _optimality(intervals, limits, weights, retained, potentials):
    keep = tuple(retained)
    result = _primal(intervals, limits, weights, keep)
    p = tuple(map(_integer, potentials))
    if len(p) != len(limits) + 1:
        raise ValueError("the flow certificate needs one potential per time boundary")
    dominance = sum(weights) + 1
    # For c+p[u]-p[v] negative an optimal arc must be saturated, and for
    # a positive reduced cost it must carry zero. Omitted intervals are flow.
    lower = 0
    for (a, b), w, present in zip(intervals, weights, keep):
        reduced = w - dominance + p[a] - p[b + 1]
        if (present and reduced < 0) or (not present and reduced > 0):
            raise ValueError("negative residual cost on an interval arc")
        lower += min(0, reduced)
    for t, (n, cap) in enumerate(zip(result["missing_counts"], limits)):
        slack = cap - n
        reduced = p[t] - p[t + 1]
        if (slack < cap and reduced < 0) or (slack and reduced > 0):
            raise ValueError("negative residual cost on a time arc")
        # The balance term -p . supply telescopes to -sum cap[t]*(p[t]-p[t+1]).
        lower += cap * (min(0, reduced) - reduced)
    cost = result["omitted_weight"] - dominance * result["omitted_count"]
    if lower != cost:
        raise ValueError("integer primal and dual objectives differ")
    result.update(exact_optimal=True, combined_cost=cost, dual_bound=lower,
                  objective_dominance=dominance, potentials=list(p))
    return result


def verify_optimality(periods, budgets, weights, retained, potentials):
    """Check a cardinality/weight optimality certificate without a greedy, LP or flow solver."""
    return _optimality(*_problem(periods, budgets, weights), retained, potentials)
