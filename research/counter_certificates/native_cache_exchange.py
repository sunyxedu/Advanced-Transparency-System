"""Exactly price the best one-word exchange in an original historical native hash archive."""

from packed_digit_runs import require


def best_swap(jobs, retained, prepaid=(), eligible=None):
    kept = set(retained)
    held = kept | set(prepaid)
    available = (set(range(len(jobs.child))) if eligible is None else set(eligible)) - held
    if not kept or not available:
        return 0, None, 0
    demand, work = jobs.factors(held)
    gain = [d * w for d, w in zip(demand, work, strict=True)]
    remove = min(kept, key=lambda p: (gain[p], p))
    add = max(available, key=lambda u: (gain[u], -u))
    saving, chosen = gain[add] - gain[remove], (remove, add)
    visited = 0
    for p in kept:
        for children_first, edges in ((True, jobs.child), (False, jobs.parents)):
            stack = list(edges[p])
            while stack:
                u = stack.pop()
                visited += 1
                if u in held:
                    continue
                if u in available:
                    correction = demand[p] * work[u] if children_first else demand[u] * work[p]
                    value = gain[u] - gain[p] + correction
                    if value > saving or (value == saving and (p, u) < chosen):
                        saving, chosen = value, (p, u)
                stack.extend(edges[u])
    return saving, chosen, visited


def improve(jobs, initial, paid=(), eligible=None):
    kept = set(initial)
    fixed = set(paid)
    require(kept.isdisjoint(fixed), "a prepaid digest cannot be sold")
    cost = jobs.cost(fixed | kept)
    history = []
    visits = 0
    while True:
        gain, pair, touched = best_swap(jobs, kept, fixed, eligible)
        visits += touched
        if gain <= 0:
            break
        p, u = pair
        kept.remove(p)
        kept.add(u)
        cost -= gain
        history.append((p, u, str(gain)))
    require(cost == jobs.cost(fixed | kept), "the historical exchange prices did not telescope")
    return cost, kept, dict(swaps=history, optimal_single_exchange_saving=str(gain), visits=visits)
