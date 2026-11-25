"""Optimize every genuine native word once paid nodes separate shared historical dependencies."""

from itertools import combinations

from native_block_slack import exact
from native_complete_block_cache import forest_problem
from native_point_cache_gain import Jobs
from packed_digit_runs import require


def shared_floor(jobs, prepaid):
    """Buy each still-shared address. Vertex-disjoint two-parent witnesses certify a storage lower bound."""
    paid = set(prepaid)
    shared = set()
    used = set()
    packing = []
    for node, parents in enumerate(jobs.parents):
        if node in paid:
            continue
        remaining = [v for v in parents if v not in paid]
        if len(remaining) < 2:
            continue
        shared.add(node)
        if node not in used:
            unused = [v for v in remaining if v not in used]
            if len(unused) >= 2:
                triple = (node, unused[0], unused[1])
                used.update(triple)
                packing.append(triple)
    # A removed binary gate can eliminate conflicts at itself and its two actual children.
    lower = max(len(packing), (len(shared) + 2) // 3)
    return shared, lower, packing


def fringe_separator(jobs, paid):
    complete, _, _, _, _ = forest_problem(jobs, paid)
    shared = {v for v, parents in enumerate(jobs.parents)
              if v not in paid and sum(p not in paid for p in parents) > 1}
    boundary = {p for v in shared for p in jobs.parents[v] if p not in paid and not complete[p]}
    pending = list(boundary)
    while pending:
        for parent in jobs.parents[pending.pop()]:
            if parent not in paid and parent not in boundary:
                require(not complete[parent], "a ragged native subtree has a complete ancestor")
                boundary.add(parent)
                pending.append(parent)
    return shared, boundary


def reduced_forest(jobs, paid, omitted, leaves):
    """Eliminate chosen ancestor-closed boundary decisions; return a real singly-parent forest."""
    rates = jobs.base.copy()
    fixed = 0
    for node in sorted(omitted, reverse=True):
        require(all(p in paid or p in omitted for p in jobs.parents[node]),
                "a variable native parent enters an omitted boundary node")
        fixed += jobs.weights[node] * rates[node]
        for child in jobs.child[node]:
            rates[child] += rates[node]

    children, weights, direct, original = [], [], [], []
    ids = [-1] * len(jobs.child)
    dummies = set()
    removed = paid | omitted
    for node, old_children in enumerate(jobs.child):
        if node in removed:
            continue
        live = [ids[c] for c in old_children if c not in removed]
        # A dummy contributes zero native work and is never a candidate. Keeping two
        # ports also preserves internal-only eligibility after cutting a paid child.
        if len(live) == 1 or (not leaves and old_children and not live):
            while len(live) < 2:
                dummy = len(children)
                dummies.add(dummy)
                live.append(dummy)
                children.append(())
                weights.append(0)
                direct.append(0)
                original.append(-1)
        ids[node] = len(children)
        children.append(tuple(live))
        weights.append(jobs.weights[node])
        direct.append(rates[node])
        original.append(node)

    graph = Jobs(children, [], weights=weights, scale_points=True)
    graph.base = direct
    graph.nroots, graph.denominator = jobs.nroots, jobs.denominator
    require(all(len(parents) <= 1 for parents in graph.parents), "an unconditioned historical node is still shared")
    parent = [parents[0] if parents else -1 for parents in graph.parents]
    roots = [v for v, p in enumerate(parent) if p < 0]
    potential = direct.copy()
    for node in reversed(range(len(children))):
        if parent[node] >= 0:
            potential[node] += potential[parent[node]]
    compiled = [True] * len(children), parent, roots, potential, 0
    return graph, compiled, dummies, original, fixed


def optimize(jobs, budget, prepaid=(), *, leaves=True):
    paid = set(prepaid)
    require(isinstance(budget, int) and budget >= 0, "invalid historical word budget")
    shared, boundary = fringe_separator(jobs, paid)
    best, retained = jobs.cost(paid), set()
    details = []
    for count in range(min(len(boundary), budget) + 1):
        for choice in combinations(sorted(boundary), count):
            selected = set(choice)
            graph, forest, dummies, original, fixed = reduced_forest(jobs, paid | selected, boundary - selected, leaves)
            eligible = sum(i >= 0 and (leaves or bool(jobs.child[i])) for i in original)
            cost, keep, lower, stats = exact(graph, min(budget - count, eligible), dummies, leaves=leaves, compiled=forest)
            keep = {original[i] for i in keep} | selected
            value = fixed + cost
            require(cost == lower and -1 not in keep and value == jobs.cost(paid | keep),
                    "lifting the selected forest words changed the original native cost")
            details.append(dict(boundary_words=sorted(choice), cost=str(value), forest_roots=len(forest[2]),
                                actual_vertices=len(original) - len(dummies), price_steps=stats.get("prices", 0),
                                slack_states=stats.get("pruned_cardinality", {}).get("states", 0)))
            if value < best:
                best, retained = value, keep
    report = dict(multiple_parent_nodes=len(shared), conditioned_boundary=len(boundary), choices=details)
    return best, retained, report
