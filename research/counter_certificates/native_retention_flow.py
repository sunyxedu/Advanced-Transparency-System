"""Lexicographic unit interval retention, with an independently checkable integer flow dual."""

from dataclasses import dataclass
from heapq import heapify, heappop, heappush
from itertools import accumulate
from math import gcd, isfinite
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
    for a, b in periods:
        a, b = _integer(a), _integer(b)
        if not 0 <= a <= b < dates:
            raise ValueError("interval outside the publication calendar")
        intervals.append((a, b))
    weights = tuple(map(_integer, weights))
    if len(weights) != len(intervals) or any(w < 0 for w in weights):
        raise ValueError("each interval needs one nonnegative retention weight")
    return intervals, budgets, weights


def _capacity_limits(intervals, budgets):
    active = [0] * (len(budgets) + 1)
    for a, b in intervals:
        active[a] += 1
        active[b + 1] -= 1
    # Retain one slack unit on every strictly redundant date. Both directions
    # of every original residual time arc are then preserved even for huge B.
    return tuple(min(b, load + 1) for b, load in zip(budgets, accumulate(active)))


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


def _dual(intervals, limits, weights, potentials, keep=None, loads=None):
    p = tuple(map(_integer, potentials))
    if len(p) != len(limits) + 1:
        raise ValueError("the flow certificate needs one potential per time boundary")
    dominance = sum(weights) + 1
    # For c+p[u]-p[v] negative an optimal arc must be saturated, and for
    # a positive reduced cost it must carry zero. Omitted intervals are flow.
    lower = 0
    for i, ((a, b), w) in enumerate(zip(intervals, weights)):
        reduced = w - dominance + p[a] - p[b + 1]
        if keep is not None:
            present = keep[i]
            if (present and reduced < 0) or (not present and reduced > 0):
                raise ValueError("negative residual cost on an interval arc")
        lower += min(0, reduced)
    for t, cap in enumerate(limits):
        reduced = p[t] - p[t + 1]
        if loads is not None:
            slack = cap - loads[t]
            if (slack < cap and reduced < 0) or (slack and reduced > 0):
                raise ValueError("negative residual cost on a time arc")
        # The balance term -p . supply telescopes to -sum cap[t]*(p[t]-p[t+1]).
        lower += cap * (min(0, reduced) - reduced)
    return p, dominance, lower


def dual_bound(periods, budgets, weights, potentials):
    """Return an exact lower bound on omitted_weight - (1+sum(weights))*omitted_count, with no primal."""
    return _dual(*_problem(periods, budgets, weights), potentials)[2]


def _optimality(intervals, limits, weights, retained, potentials):
    keep = tuple(map(_integer, retained))
    result = _primal(intervals, limits, weights, keep)
    p, dominance, lower = _dual(intervals, limits, weights, potentials, keep, result["missing_counts"])
    cost = result["omitted_weight"] - dominance * result["omitted_count"]
    if lower != cost:
        raise ValueError("integer primal and dual objectives differ")
    result.update(exact_optimal=True, combined_cost=cost, dual_bound=lower,
                  objective_dominance=dominance, potentials=list(p))
    return result


def verify_optimality(periods, budgets, weights, retained, potentials):
    """Check a cardinality/weight optimality certificate without a greedy, LP or flow solver."""
    return _optimality(*_problem(periods, budgets, weights), retained, potentials)


@dataclass(slots=True)
class _Arc:
    u: int
    v: int
    cap: int
    cost: int
    flow: int


def _balance(arcs, flows, vertices):
    supply = [0] * vertices
    for arc, amount in zip(arcs, flows):
        supply[arc.u] += amount
        supply[arc.v] -= amount
    return supply


def _adjacent(arcs, vertices):
    adjacent = [[] for _ in range(vertices)]
    for i, edge in enumerate(arcs):
        adjacent[edge.u].append(2 * i)
        adjacent[edge.v].append(2 * i + 1)
    return adjacent


def _distances(arcs, adjacent, potential, distance, stop=None):
    """Nonnegative reduced-cost shortest paths from the supplied finite initial distances."""
    heap = [(d, u) for u, d in enumerate(distance) if d is not None]
    heapify(heap)
    pred = [-1] * len(adjacent)
    while heap:
        d, u = heappop(heap)
        if d != distance[u]:
            continue
        if u == stop:
            break
        for side in adjacent[u]:
            edge = arcs[side // 2]
            if side & 1:
                if not edge.flow:
                    continue
                v, cost = edge.u, -edge.cost
            else:
                if edge.flow == edge.cap:
                    continue
                v, cost = edge.v, edge.cost
            reduced = cost + potential[u] - potential[v]
            if reduced < 0:
                raise RuntimeError("infeasible Dijkstra potential")
            total = d + reduced
            if distance[v] is None or total < distance[v]:
                distance[v] = total
                pred[v] = side
                heappush(heap, (total, v))
    return pred


def _pseudoflow(arcs, old, potential, vertices):
    """Saturate all strictly profitable residual arcs and record the necessary balance repair."""
    changes = []
    need = [0] * vertices
    for edge, before in zip(arcs, old):
        reduced = edge.cost + potential[edge.u] - potential[edge.v]
        after = before if reduced == 0 else (edge.cap if reduced < 0 else 0)
        changes.append(after)
        need[edge.u] += before - after
        need[edge.v] -= before - after
    return sum(n for n in need if n > 0), changes, need


def _repair(arcs, vertices, hint):
    start = [edge.flow for edge in arcs]
    demand, flows, need = _pseudoflow(arcs, start, hint, vertices)
    p = list(hint)
    # The zero-potential fallback only removes nonnegative-cost shortcut flow.
    # Its positive imbalance is at most the total number of original intervals.
    if demand:
        alternate = _pseudoflow(arcs, start, [0] * vertices, vertices)
        if alternate[0] < demand:
            demand, flows, need = alternate
            p = [0] * vertices
    for edge, amount in zip(arcs, flows):
        edge.flow = amount
    if demand == 0:
        return p, 0, 0
    source, sink = vertices, vertices + 1
    end_real = len(arcs)
    for v, n in enumerate(need):
        if n > 0:
            arcs.append(_Arc(source, v, n, 0, 0))
        elif n < 0:
            arcs.append(_Arc(v, sink, -n, 0, 0))
    p.extend((max(p), min(p)))
    adjacent = _adjacent(arcs, vertices + 2)
    units, augmentations = demand, 0
    while demand:
        dist = [None] * (vertices + 2)
        dist[source] = 0
        pred = _distances(arcs, adjacent, p, dist, sink)
        if dist[sink] is None:
            raise RuntimeError("known feasible old flow could not be repaired")
        for v, d in enumerate(dist):
            p[v] += dist[sink] if d is None else min(d, dist[sink])
        path = []
        amount = demand
        v = sink
        while v != source:
            side = pred[v]
            edge = arcs[side // 2]
            path.append((edge, side & 1))
            if side & 1:
                amount = min(amount, edge.flow)
                v = edge.v
            else:
                amount = min(amount, edge.cap - edge.flow)
                v = edge.u
        for edge, reverse in path:
            edge.flow += -amount if reverse else amount
        demand -= amount
        augmentations += 1
    del arcs[end_real:]
    return p[:vertices], augmentations, units


def _lp_start(arcs, shortcuts, cardinal, min_weight):
    """Optional numerical seed on the network face fixed by the dates. All decisions are rechecked."""
    try:
        import numpy as np
        from scipy.optimize import linprog
        from scipy.sparse import csc_matrix
    except ImportError:
        return None, "unavailable"
    vertices = len(cardinal)
    diffs = [edge.cost - min_weight for edge in arcs[:shortcuts]]
    divisor = 0
    for d in diffs:
        divisor = gcd(divisor, d)
    divisor = max(1, divisor)
    # A very large input weight or a low-order distinction can survive only
    # in the exact phase. Never convert a huge Python integer directly to float.
    shift = max(0, (max(diffs) // divisor).bit_length() - 34)
    unit = divisor << shift
    objective = [d // unit for d in diffs] + [0] * (len(arcs) - shortcuts)
    rows = np.empty(2 * len(arcs), dtype=np.int64)
    rows[::2] = [a.u for a in arcs]
    rows[1::2] = [a.v for a in arcs]
    values = np.tile([1., -1.], len(arcs))
    matrix = csc_matrix((values, rows, np.arange(0, len(rows) + 1, 2)), shape=(vertices, len(arcs)))
    flows = [a.flow for a in arcs]
    supply = _balance(arcs, flows, vertices)
    try:
        solution = linprog(objective, A_eq=matrix, b_eq=supply, bounds=[(0, a.cap) for a in arcs],
                           method="highs-ds", options={"maxiter": max(100, len(arcs) + vertices)})
    except (ArithmeticError, ValueError, RuntimeError):
        return None, "solver-failed"
    if not solution.success or not all(map(isfinite, solution.x)) or not all(map(isfinite, solution.eqlin.marginals)):
        return None, "not-optimal"
    candidate = [round(float(x)) for x in solution.x]
    if all(0 <= x <= a.cap for a, x in zip(arcs, candidate)) and _balance(arcs, candidate, vertices) == supply:
        if sum(a.cost * (x - a.flow) for a, x in zip(arcs, candidate)) <= 0:
            for a, x in zip(arcs, candidate):
                a.flow = x
    p = [-round(float(y)) * unit - min_weight * b for y, b in zip(solution.eqlin.marginals, cardinal)]
    return p, "rounded-seed"


def maximize_retained(periods, budgets, weights, *, seed=None, use_lp=True):
    """Minimize retained terms, then maximize their nonnegative integer weights.

    Return a 0/1 bytearray and an independently verifiable integer certificate.
    An optional feasible seed guides tie resolution. Identical terms are
    aggregated by (first, last, weight); the first members of an identical
    group are omitted when its count is split. With use_lp=False the entire
    solve uses integer operations without importing NumPy or SciPy.
    """
    intervals, budgets, weights = _problem(periods, budgets, weights)
    limits = _capacity_limits(intervals, budgets)
    greedy = minimum_cache(intervals, limits)
    k = sum(greedy)
    if seed is not None:
        seed = tuple(map(_integer, seed))
        value = _primal(intervals, limits, weights, seed)
        if value["retained_count"] == k and value["retained_weight"] >= sum(w for w, b in zip(weights, greedy) if b):
            greedy = seed
    lower, dates = cache_certificate(intervals, limits)
    if lower != k:
        raise RuntimeError("minimum cache and independent date certificate disagree")
    marks = set(dates)
    vertices = len(limits) + 1
    cardinal = [0]
    for t in range(len(limits)):
        cardinal.append(cardinal[-1] - int(t in marks))

    keyed = {}
    group_of = []
    groups = []
    for (a, b), w, bit in zip(intervals, weights, greedy):
        key = a, b + 1, w
        i = keyed.get(key)
        if i is None:
            i = len(groups)
            keyed[key] = i
            groups.append(_Arc(a, b + 1, 0, w, 0))
        group_of.append(i)
        groups[i].cap += 1
        groups[i].flow += 1 - bit
    del keyed

    # Equality in the cardinality certificate forces every zero-hit interval
    # omitted, every multiple-hit interval kept, and zero slack on marked dates.
    # All other interval arcs have unit contact with the certificate date set.
    arcs = []
    for edge in groups:
        hits = cardinal[edge.u] - cardinal[edge.v]
        if hits == 1:
            arcs.append(edge)
        elif edge.flow != (edge.cap if hits == 0 else 0):
            raise RuntimeError("flow outside the known minimum-cardinality face")
    shortcuts = len(arcs)
    free_weight = sum(a.cap * a.cost for a in arcs)
    min_weight = min((a.cost for a in arcs), default=0)
    max_weight = max((a.cost for a in arcs), default=0)
    loads = _primal(intervals, limits, weights, greedy)["missing_counts"]
    for t, (cap, load) in enumerate(zip(limits, loads)):
        if t in marks:
            if load != cap:
                raise RuntimeError("nontight cardinality certificate date")
        elif cap:
            arcs.append(_Arc(t, t + 1, cap, 0, cap - load))

    status = "unneeded"
    hint = None
    if use_lp and shortcuts >= 64 and min_weight != max_weight:
        hint, status = _lp_start(arcs, shortcuts, cardinal, min_weight)
    if hint is None:
        hint = [-min_weight * v for v in cardinal]
    p, augments, units = _repair(arcs, vertices, hint)
    # Canonicalize disconnected-node offsets if necessary. Multi-source
    # shortest paths from a virtual zero-cost source yield actual distances in
    # [-free_weight,0], since a simple path visits each real shortcut at most once.
    if max(p) - min(p) > free_weight:
        ceiling = max(p)
        dist = [ceiling - v for v in p]
        _distances(arcs, _adjacent(arcs, vertices), p, dist)
        p = [d + v - ceiling for v, d in zip(p, dist)]
    dominance = sum(weights) + 1
    combined = [dominance * b + v for b, v in zip(cardinal, p)]
    remaining = [a.flow for a in groups]
    keep = bytearray(len(intervals))
    for i, g in enumerate(group_of):
        if remaining[g]:
            remaining[g] -= 1
        else:
            keep[i] = 1
    info = _optimality(intervals, budgets, weights, keep, combined)
    if info["retained_count"] != k:
        raise RuntimeError("changed certified minimum cardinality")
    info.update(cardinality_dates=dates, group_count=len(groups), variable_groups=shortcuts,
                lp_seed=status, exact_augmentations=augments, exact_units=units)
    return keep, info
