"""Certified price splitting across the original chronological block forest and its dated suffixes."""

from functools import lru_cache
from math import isqrt

from native_block_price import priced
from native_complete_block_cache import forest_problem
from native_fringe_work_bound import chains
from packed_digit_runs import require


def project(prices, total):
    """Integer simplex projection, distributing the rounding remainder in stable coordinate order."""
    order = sorted(range(len(prices)), key=prices.__getitem__, reverse=True)
    active_sum = 0
    active = 0
    for i in order:
        if active and prices[i] * active <= active_sum - total:
            break
        active += 1
        active_sum += prices[i]
    quotient, remainder = divmod(active_sum - total, active)
    result = [0] * len(prices)
    for index, i in enumerate(order[:active]):
        result[i] = prices[i] - quotient - int(index < remainder)
    require(min(result) >= 0 and sum(result) == total, "invalid per-word dual price allocation")
    return result


def split_bound(jobs, first, prepaid, budget, numerator, denominator, *, depth, rounds, feasible_cost=None, witness=False):
    require(depth >= 0 and rounds >= 1 and numerator > 0, "invalid CT price split")
    paid = set(prepaid)
    fringe, dated_paths = chains(jobs, first, paid)
    # A fixed integer grid changes the choices of the dual search, never the lower-bound inequality.
    numerator *= 256
    denominator *= 256
    complete, parent, roots, potential, fixed = forest_problem(jobs, paid | fringe)
    compiled = complete, parent, roots, [v * denominator for v in potential], fixed * denominator
    clone_node, clone_children, groups, origins = [], [], {}, []

    def clone(v, levels, origin):
        if v in paid or levels == 0:
            return None
        children = [c for child in jobs.child[v] if (c := clone(child, levels - 1, origin)) is not None]
        index = len(clone_node)
        clone_node.append(v)
        clone_children.append(children)
        origins.append(origin)
        groups.setdefault(v, []).append(index)
        return index

    entry = {r: [j for c in jobs.child[r] if c < first and (j := clone(c, depth, r)) is not None] for r in sorted(fringe)}
    clones = [0] * len(clone_node)
    original_price = [numerator] * len(jobs.child)
    best_bound = None
    best_shares = []
    trajectory = []
    for iteration in range(rounds):
        raw, selected, _ = priced(jobs, numerator, prepaid=paid | fringe, compiled=compiled, tariffs=original_price)
        objective = raw * denominator + sum(original_price[v] for v in selected)
        clone_bought = set()

        @lru_cache(None)
        def shadow(v, incoming):
            skip = jobs.weights[clone_node[v]] * incoming + sum(shadow(c, incoming)[0] for c in clone_children[v])
            return (clones[v], True) if clones[v] < skip else (skip, False)

        def recover(v, incoming):
            if shadow(v, incoming)[1]:
                clone_bought.add(v)
            else:
                for child in clone_children[v]:
                    recover(child, incoming)

        for path in dated_paths:
            p = [0]
            for node in path:
                p.append(p[-1] + denominator * jobs.base[node])
            choices = {}

            @lru_cache(None)
            def date_cost(i, a):
                if i == len(path):
                    return 0
                r = path[i]
                incoming = p[i + 1] - p[a]
                skip = jobs.weights[r] * incoming + sum(shadow(c, incoming)[0] for c in entry[r]) + date_cost(i + 1, a)
                buy = numerator + date_cost(i + 1, i + 1)
                choices[i, a] = buy < skip
                return min(buy, skip)

            objective += date_cost(0, 0)
            anchor = 0
            for i, node in enumerate(path):
                if choices[i, anchor]:
                    anchor = i + 1
                else:
                    for c in entry[node]:
                        recover(c, p[i + 1] - p[anchor])
            date_cost.cache_clear()
        shadow.cache_clear()
        lower = objective - numerator * budget
        if best_bound is None or lower > best_bound:
            best_bound = lower
            if witness:
                best_shares = clones.copy()
        active = []
        norm = 0
        step = 2 * numerator // (1 + isqrt(iteration + 1))
        for v, copies in groups.items():
            chosen = [v in selected, *[i in clone_bought for i in copies]]
            buyers = sum(chosen)
            if buyers == 0 or buyers == len(chosen):
                continue
            active.append((v, copies, chosen))
            norm += (buyers * (len(chosen) - buyers) + len(chosen) - 1) // len(chosen)
        if feasible_cost is not None:
            gap = denominator * feasible_cost - lower
            require(gap >= 0, "a dual trajectory exceeded the cost of real native words")
            if norm and gap:
                step = max(1, min(step, gap // norm))
        for v, copies, chosen in active:
            prices = [original_price[v], *[clones[i] for i in copies]]
            values = project([x + step * taken for x, taken in zip(prices, chosen, strict=True)], numerator)
            original_price[v] = values[0]
            for i, price in zip(copies, values[1:], strict=True):
                clones[i] = price
        trajectory.append((lower, len(active)))
        if not active:
            break
    stats = dict(clones=len(clones), distinct_originals=len(groups), trajectory=trajectory)
    if witness:
        stats["witness"] = dict(price=str(numerator), denominator=str(denominator), depth=depth, budget=budget,
                                shares=[[r, v, str(a)] for r, v, a in zip(origins, clone_node, best_shares, strict=True) if a])
    return best_bound, denominator, stats
