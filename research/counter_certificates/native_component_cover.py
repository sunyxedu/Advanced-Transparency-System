"""Complete directed-ball anchor choices for the native component routes."""

from collections import defaultdict
from heapq import heapify, heappop, heappush


def options(components, budget):
    """True possible single anchors for every demand outside the free radius."""
    if type(budget) is not int or budget < 0:
        raise ValueError('a nonnegative integral native hash budget is required')
    reverse = defaultdict(set)
    for source, edges in components.adj.items():
        for dest, _ in edges:
            reverse[dest].add(source)
    rows = {}
    for demand in sorted(components.demands):
        if components.distance[demand] <= budget:
            continue
        ball = {demand}
        frontier = ball
        for _ in range(budget):
            frontier = {source for target in frontier for source in reverse[target]} - ball
            if not frontier:
                break
            ball.update(frontier)
        if components.j in ball:
            raise ValueError('free origin in a supposedly uncovered directed ball')
        rows[demand] = tuple(sorted(ball))
    return rows


def incidence(rows):
    columns = defaultdict(set)
    for d, row in rows.items():
        for g in row:
            columns[g].add(d)
    return columns


def greedy_cover(rows, columns):
    remaining = set(rows)
    counts = {g: len(covered) for g, covered in columns.items()}
    heap = [(-count, g) for g, count in counts.items()]
    heapify(heap)
    chosen = []
    while remaining:
        negative, g = heappop(heap)
        if -negative != counts[g]:
            continue
        chosen.append(g)
        for d in columns[g] & remaining:
            remaining.remove(d)
            for other in rows[d]:
                counts[other] -= 1
                if counts[other]:
                    heappush(heap, (-counts[other], other))
    use = {d: 0 for d in rows}
    for g in chosen:
        for d in columns[g]:
            use[d] += 1
    kept = set(chosen)
    for g in reversed(chosen):
        if all(use[d] > 1 for d in columns[g]):
            for d in columns[g]:
                use[d] -= 1
            kept.remove(g)
    return kept


def packing(rows, columns):
    """Cheap pairwise-disjoint demand-ball certificate."""
    used, chosen = set(), []
    by_conflict = lambda d: (sum(len(columns[g]) for g in rows[d]), len(rows[d]), d)
    for d in sorted(rows, key=by_conflict):
        if used.isdisjoint(rows[d]):
            chosen.append(d)
            used.update(rows[d])
    return chosen


def components_of(rows, columns):
    """Independent incidence components; lower bounds may be rounded separately."""
    remaining = set(rows)
    for first in sorted(rows):
        if first not in remaining:
            continue
        remaining.remove(first)
        ds, gs, queue = {first}, set(), [first]
        while queue:
            for g in rows[queue.pop()]:
                if g not in gs:
                    gs.add(g)
                    take = columns[g] & remaining
                    remaining.difference_update(take)
                    ds.update(take)
                    queue.extend(take)
        yield sorted(ds), sorted(gs)


def verify(components, budget, certificate):
    """Verify integral cover and packing / exact rational dual using only integers."""
    rows = options(components, budget)
    columns = incidence(rows)
    selected = set(certificate['anchors'])
    if len(selected) != len(certificate['anchors']) or not selected <= columns.keys():
        raise ValueError('noncanonical anchor selection')
    if any(selected.isdisjoint(choices) for choices in rows.values()):
        raise ValueError('uncovered genuine demand')
    _, dist, _ = components.routes(selected)
    if any(dist[g] > budget for g in components.demands):
        raise ValueError('anchor certificate does not serve a genuine original demand')
    scale = certificate['denominator']
    if type(scale) is not int or scale <= 0:
        raise ValueError('invalid dual denominator')
    weights = dict(certificate['dual'])
    if len(weights) != len(certificate['dual']) or any(d not in rows or type(w) is not int or not 0 < w <= scale for d,w in weights.items()):
        raise ValueError('invalid rational packing')
    if any(sum(weights.get(d, 0) for d in covered) > scale for covered in columns.values()):
        raise ValueError('rational lower exceeds a candidate anchor capacity')
    fractional = dict(certificate['fractional_cover'])
    if (len(fractional) != len(certificate['fractional_cover'])
            or any(g not in columns or type(w) is not int or not 0 < w <= scale for g,w in fractional.items())):
        raise ValueError('invalid rational cover')
    used = set()
    packed = set(certificate['packing'])
    if len(packed) != len(certificate['packing']):
        raise ValueError('repeated packed demand')
    for d in packed:
        if d not in rows or not used.isdisjoint(rows[d]):
            raise ValueError('intersecting demand balls in packing')
        used.update(rows[d])
    lower = packing_upper = 0
    for ds, gs in components_of(rows, columns):
        mass = sum(weights.get(d, 0) for d in ds)
        lower += max(len(packed.intersection(ds)), (mass + scale - 1) // scale)
        covering = sum(fractional.get(g, 0) for g in gs)
        integer_upper = len(selected.intersection(gs))
        if covering:
            if any(sum(fractional.get(g, 0) for g in rows[d]) < scale for d in ds):
                raise ValueError('fractional cover misses a demand')
            integer_upper = min(integer_upper, covering // scale)
        packing_upper += integer_upper
    if (certificate['upper'] != len(selected) or certificate['lower'] != lower
            or certificate['packing_upper'] != packing_upper):
        raise ValueError('incorrect reported anchor bounds')
    return lower, len(selected)


def solve(components, budget, seconds=30):
    """Optimize full-DAG anchor balls with independently checkable bounds.

    The certificate is JSON-compatible. LP/MIP are planning aids; verify()
    accepts no floating point objectives, solver status, or assumed optimality.
    """
    from time import monotonic
    import numpy as np
    from scipy.optimize import Bounds, LinearConstraint, linprog, milp
    from scipy.sparse import csr_array

    deadline = monotonic() + max(0.0, seconds)
    rows = options(components, budget)
    columns = incidence(rows)
    islands = list(components_of(rows, columns))
    tree, _, _ = components.cover(budget)
    cover = greedy_cover(rows, columns)
    # The tree heuristic can select a non-useful anchor in the fixed DAG. Drop
    # such selectors when using it as an upper bound.
    tree = tree.intersection(columns)
    if not all(tree.intersection(r) for r in rows.values()):
        raise ValueError('old shortest-path-tree control did not cover the ball system')
    packed = set(packing(rows, columns))
    chosen, final_packing, weights, fractional = set(), set(), {}, {}
    scale = 65536
    stats = dict(components=len(islands), tree=len(tree), greedy=len(cover), lp=0, cover_mip=0, packing_mip=0)
    lower = packing_upper = 0
    for ds, gs in sorted(islands, key=lambda item: -len(item[0])):
        upper = min((cover.intersection(gs), tree.intersection(gs)), key=lambda s: (len(s), sorted(s)))
        lower_set = packed.intersection(ds)
        bound = len(lower_set)
        floor_bound = len(upper)
        if bound < len(upper) and monotonic() < deadline:
            by_group = {g: j for j, g in enumerate(gs)}
            indices, indptr = [], [0]
            for d in ds:
                indices.extend(by_group[g] for g in rows[d])
                indptr.append(len(indices))
            matrix = csr_array((np.ones(len(indices)), np.array(indices, dtype=np.int32),
                                np.array(indptr, dtype=np.int32)), shape=(len(ds), len(gs)))
            ones_r, ones_c = np.ones(len(ds)), np.ones(len(gs))
            lp = linprog(ones_c, A_ub=-matrix, b_ub=-ones_r, bounds=(0,None), method='highs',
                         options={'time_limit': max(0.001, deadline-monotonic())})
            stats['lp'] += 1
            if lp.success:
                mass = np.rint(-scale * lp.ineqlin.marginals).clip(0, scale).astype(np.int64)
                # Round down any remaining column overflow using integral costs.
                by_col = matrix.tocsc()
                for j in range(len(gs)):
                    ids = by_col.indices[by_col.indptr[j]:by_col.indptr[j + 1]]
                    excess = int(mass[ids].sum()) - scale
                    if excess > 0:
                        for i in ids:
                            take = min(int(mass[i]), excess)
                            mass[i] -= take
                            excess -= take
                            if not excess:
                                break
                weights.update((d, int(w)) for d, w in zip(ds, mass, strict=True) if w)
                bound = max(bound, (int(mass.sum()) + scale - 1) // scale)
                covering = np.rint(scale * lp.x).clip(0, scale).astype(np.int64)
                for i in range(len(ds)):
                    ids = matrix.indices[matrix.indptr[i]:matrix.indptr[i + 1]]
                    missing = scale - int(covering[ids].sum())
                    if missing > 0:
                        covering[ids[0]] += missing
                fractional.update((g, int(w)) for g,w in zip(gs, covering, strict=True) if w)
                floor_bound = min(floor_bound, int(covering.sum()) // scale)
                fractional_cover = {g for g, x in zip(gs, lp.x, strict=True) if x > 1e-9}
                if len(fractional_cover) < len(upper) and all(fractional_cover.intersection(rows[d]) for d in ds):
                    upper = fractional_cover
                from_dual = {d for d, w in zip(ds, mass, strict=True) if w == scale}
                if len(from_dual) > len(lower_set):
                    lower_set = from_dual
            if bound < len(upper) and monotonic() < deadline:
                result = milp(ones_c, integrality=np.ones(len(gs)), bounds=Bounds(0, 1),
                              constraints=LinearConstraint(matrix, ones_r, np.inf),
                              options={'time_limit': max(0.001, (deadline-monotonic())/2), 'mip_rel_gap': 0.0})
                stats['cover_mip'] += 1
                if result.x is not None:
                    candidate = {g for g, x in zip(gs, result.x, strict=True) if x > 0.5}
                    if len(candidate) < len(upper) and all(candidate.intersection(rows[d]) for d in ds):
                        upper = candidate
            if len(lower_set) < min(floor_bound, len(upper)) and monotonic() < deadline:
                result = milp(-ones_r, integrality=np.ones(len(ds)), bounds=Bounds(0, 1),
                              constraints=LinearConstraint(matrix.T, -np.inf, ones_c),
                              options={'time_limit': max(0.001, deadline-monotonic()), 'mip_rel_gap': 0.0})
                stats['packing_mip'] += 1
                if result.x is not None:
                    take = {d for d, x in zip(ds, result.x, strict=True) if x > 0.5}
                    if len(take) > len(lower_set) and all(len(take.intersection(columns[g])) <= 1 for g in gs):
                        lower_set = take
        chosen.update(upper)
        final_packing.update(lower_set)
        lower += max(bound, len(lower_set))
        packing_upper += min(len(upper), floor_bound)
    result = dict(anchors=sorted(chosen), packing=sorted(final_packing), dual=sorted(weights.items()),
                  fractional_cover=sorted(fractional.items()), packing_upper=packing_upper,
                  denominator=scale, lower=lower, upper=len(chosen), details=stats)
    verify(components, budget, result)
    return result
