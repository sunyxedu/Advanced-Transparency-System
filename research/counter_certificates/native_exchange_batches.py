"""Reach exact one-exchange local optimality while repricing nearby old proof work after each change."""

from native_cache_exchange import best_swap
from packed_digit_runs import require


def improve_batch(jobs, initial, prepaid=(), eligible=None, *, check=False):
    kept = set(initial)
    paid = set(prepaid)
    require(kept.isdisjoint(paid), "a fixed word cannot be exchanged")
    allowed = (set(range(len(jobs.child))) if eligible is None else set(eligible)) - paid
    require(kept <= allowed, "unpaid initial words lie outside the movable domain")
    held = kept | paid
    demand, work = jobs.factors(held)
    old = jobs.cost(held)
    total = old
    history, sizes = [], []
    probes = changed = 0

    def change(node, direction):
        nonlocal changed
        if direction == 1:
            held.remove(node)
        else:
            held.add(node)
        for edges, field, delta in ((jobs.parents, work, direction * work[node]),
                                    (jobs.child, demand, direction * demand[node])):
            if not delta:
                continue
            stack = list(edges[node])
            while stack:
                other = stack.pop()
                field[other] += delta
                changed += 1
                if other not in held:
                    stack.extend(edges[other])

    while True:
        available = allowed - kept
        if not kept or not available:
            break
        gain = [d * w for d, w in zip(demand, work, strict=True)]
        candidates = []
        # This list includes the best base exchange even when its two addresses are incomparable.
        selling = sorted(kept, key=lambda p: (gain[p], p))
        buying = sorted(available, key=lambda u: (-gain[u], u))
        for p, u in zip(selling, buying):
            value = gain[u] - gain[p]
            if value <= 0:
                break
            candidates.append((value, p, u))
        # One best interacting proposal per held word suffices to detect every positive case.
        for p in kept:
            best, addition = 0, None
            for down, edges in ((True, jobs.child), (False, jobs.parents)):
                stack = list(edges[p])
                while stack:
                    u = stack.pop()
                    probes += 1
                    if u in held:
                        continue
                    if u in available:
                        extra = demand[p] * work[u] if down else demand[u] * work[p]
                        value = gain[u] - gain[p] + extra
                        if value > best or (best > 0 and value == best and u < addition):
                            best, addition = value, u
                    stack.extend(edges[u])
            if best:
                candidates.append((best, p, addition))
        if not candidates:
            break
        accepted = 0
        for _, p, u in sorted(candidates, key=lambda x: (-x[0], x[1], x[2])):
            if p not in kept or u in kept:
                continue
            loss = demand[p] * work[p]
            change(p, 1)
            net = demand[u] * work[u] - loss
            if net <= 0:
                change(p, -1)
                continue
            change(u, -1)
            kept.remove(p)
            kept.add(u)
            total -= net
            accepted += 1
            history.append((p, u, str(net)))
            if check:
                assert jobs.cost(held) == total and (demand, work) == jobs.factors(held)
        require(accepted > 0, "an exact positive proposal failed in its original state")
        sizes.append(accepted)
    require(kept | paid == held and jobs.cost(held) == total, "wrong final native cost after local updates")
    remaining, _, _ = best_swap(jobs, kept, paid, allowed)
    require(remaining <= 0, "missed a profitable native exchange at the declared optimum")
    return total, kept, dict(swaps=history, passes=sizes, nodes_repriced=changed, visits=probes,
                             optimal_single_exchange_saving=str(remaining))
