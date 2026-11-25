"""Solve unsupported CT word quotas by pruning the exact tree DP with a certified price bound."""

from functools import lru_cache

from native_block_budget_certificate import hard
from native_complete_block_cache import forest_problem
from packed_digit_runs import require


def exact(jobs, budget, prepaid=(), *, leaves=True, compiled=None):
    prepaid = set(prepaid)
    upper, selected, lower, stats = hard(jobs, budget, prepaid, leaves=leaves, compiled=compiled)
    if upper == lower:
        return upper, selected, lower, stats

    if compiled is None:
        compiled = forest_problem(jobs, prepaid)
    aligned, _, roots, potential, fixed = compiled
    eligible = [v for v, complete in enumerate(aligned)
                if complete and v not in prepaid and (leaves or jobs.child[v])]
    additions, _, _ = jobs.greedy(budget - len(selected), pinned=selected | prepaid, eligible=eligible)
    incumbent = selected | set(additions)
    require(len(incumbent) == budget, "could not fill the hard quota from actual complete words")
    upper = jobs.cost(incumbent | prepaid)
    price = stats["price_num"]
    denominator = stats["price_den"]
    dual = lower * denominator + price * budget
    require(dual.denominator == 1, "nonintegral scaled price optimum")
    dual = int(dual)
    limit = upper * denominator + price * budget - dual
    require(limit >= 0, "a feasible archive improved the exact price bound")
    unreachable = limit + 1

    # Signed differences allow either local decision to be priced for any incoming ancestor.
    # Only differences up to the global remaining slack can occur in a winning solution.
    difference = [None] * len(potential)
    path = [0]

    def thresholds(node):
        current = denominator * potential[node]
        path.append(current)
        children = jobs.child[node]
        left = thresholds(children[0]) if children else None
        right = thresholds(children[1]) if children else None
        take = (0 if node in prepaid else price) + (left[-1] + right[-1] if children else 0)
        path.pop()
        table = []
        costs = []
        for depth, earlier in enumerate(path):
            bypass = jobs.weights[node] * (current - earlier) + (left[depth] + right[depth] if children else 0)
            advantage = bypass - take
            if node in prepaid:
                table.append(unreachable)
                costs.append(take)
            elif not children and not leaves:
                table.append(-unreachable)
                costs.append(bypass)
            else:
                table.append(max(-unreachable, min(unreachable, advantage)))
                costs.append(min(bypass, take))
        difference[node] = table
        return costs

    baseline = denominator * fixed + sum(thresholds(root)[0] for root in roots)
    require(baseline == dual, "independent ancestor program disagrees on the supporting price")
    empty = {0: (0, False, 0)}
    counters = dict(states=0, retained_counts=0, candidate_pairs=0)

    def combine(target, left, right, fee=0, extra=0, buy=False):
        for k_left, (cost_left, _, _) in left.items():
            partial = cost_left + extra
            if partial > limit:
                continue
            for k_right, (cost_right, _, _) in right.items():
                counters["candidate_pairs"] += 1
                count = k_left + k_right + fee
                cost = partial + cost_right
                if count <= budget and cost <= limit and (count not in target or cost < target[count][0]):
                    target[count] = (cost, buy, k_left)

    @lru_cache(None)
    def choices(node, anchor):
        children = jobs.child[node]
        depth = len(difference[node])
        advantage = difference[node][anchor]
        result = {}
        for buy, extra in ((False, max(0, advantage)), (True, max(0, -advantage))):
            if extra > limit:
                continue
            next_anchor = depth if buy else anchor
            left = choices(children[0], next_anchor) if children else empty
            right = choices(children[1], next_anchor) if children else empty
            fee = int(buy and node not in prepaid)
            combine(result, left, right, fee, extra, buy)
        counters["states"] += 1
        counters["retained_counts"] += len(result)
        return result

    prefixes = [empty]
    for root in roots:
        combined = {}
        combine(combined, prefixes[-1], choices(root, 0))
        prefixes.append(combined)
    require(budget in prefixes[-1], "pruning lost the incumbent at the requested quota")
    best_excess = prefixes[-1][budget][0]
    retained = set()
    todo = []
    remaining = budget
    for index in reversed(range(len(roots))):
        before = prefixes[index + 1][remaining][2]
        todo.append((roots[index], 0, remaining - before))
        remaining = before
    while todo:
        node, anchor, count = todo.pop()
        _, buy, left = choices(node, anchor)[count]
        fee = int(buy and node not in prepaid)
        if fee:
            retained.add(node)
        if jobs.child[node]:
            a, b = jobs.child[node]
            child_anchor = len(difference[node]) if buy else anchor
            todo.extend(((a, child_anchor, left), (b, child_anchor, count - fee - left)))
    choices.cache_clear()
    value = jobs.cost(prepaid | retained)
    require(len(retained) == budget and denominator * value + price * budget == dual + best_excess,
            "recovered physical words fail the exact hard-quota certificate")
    stats.update(price_lower=str(lower), incumbent_slack=str(limit),
                 exact_excess=str(best_excess), pruned_cardinality=counters)
    return value, retained, value, stats
