"""Primal and dual bounds for all historical CT digest positions, including interacting right fringes."""

from functools import lru_cache

from native_block_price import priced
from native_complete_block_cache import forest_problem
from packed_digit_runs import require


def chains(jobs, first, prepaid):
    fringe = set(range(first, len(jobs.child))) - prepaid
    successor = {v: next((c for c in jobs.child[v] if c in fringe), None) for v in fringe}
    roots = fringe - set(successor.values())
    result = []
    for root in sorted(roots):
        path = []
        node = root
        while node is not None:
            require(sum(c in fringe for c in jobs.child[node]) <= 1, "branching native right boundary")
            path.append(node)
            node = successor[node]
        result.append(path)
    require(sum(map(len, result)) == len(fringe), "non-perfect words do not form disjoint date paths")
    return fringe, result


def price_chains(jobs, paths, weights, price, denominator):
    """Exact independent date records once a cold perfect-subtree cost has been supplied."""
    chosen = set()
    total = 0
    for path in paths:
        potential = [0]
        for node in path:
            potential.append(potential[-1] + denominator * jobs.base[node])
        decisions = {}

        @lru_cache(None)
        def best(depth, anchor):
            if depth == len(path):
                return 0
            node = path[depth]
            skip = weights[node] * (potential[depth + 1] - potential[anchor]) + best(depth + 1, anchor)
            take = price + best(depth + 1, depth + 1)
            decisions[depth, anchor] = take < skip
            return min(skip, take)

        total += best(0, 0)
        anchor = 0
        for depth, node in enumerate(path):
            if decisions[depth, anchor]:
                chosen.add(node)
                anchor = depth + 1
        best.cache_clear()
    return total, chosen


def bounded(jobs, first, prepaid, budget, price, denominator, *, seed=()):
    """Divide the true cost at each ragged-to-perfect edge. Dropping nonnegative crossing work is a lower bound."""
    paid = set(prepaid)
    fringe, paths = chains(jobs, first, paid)
    compiled = forest_problem(jobs, paid | fringe)
    complete, parent, roots, potential, fixed = compiled
    scaled = complete, parent, roots, [v * denominator for v in potential], fixed * denominator
    direct, aligned, _ = priced(jobs, price, compiled=scaled, prepaid=paid | fringe)
    ragged_lower, _ = price_chains(jobs, paths, jobs.weights, price, denominator)
    bound = denominator * direct + price * len(aligned) + ragged_lower - price * budget

    def extra_weights(x):
        keep = paid | x
        _, uncovered = jobs.factors(keep)
        return {r: jobs.weights[r] + sum(uncovered[c] for c in jobs.child[r] if c < first and c not in keep)
                for r in fringe}

    feasible = set(seed)
    require(len(feasible) <= budget and not feasible.intersection(paid), "invalid native seed")
    order, _, _ = jobs.greedy(budget, pinned=paid)
    greedy = set(order)
    if jobs.cost(paid | greedy) < jobs.cost(paid | feasible):
        feasible = greedy
    value = jobs.cost(paid | feasible)
    rounds = []
    for _ in range(16):
        x = feasible - fringe
        costs = extra_weights(x)
        rag_price, y = price_chains(jobs, paths, costs, price, denominator)
        identity = denominator * jobs.cost(paid | x | fringe) + rag_price - price * len(y)
        require(identity == denominator * jobs.cost(paid | x | y),
                "conditional ragged and complete costs do not add to the native work")
        if y == feasible.intersection(fringe):
            break
        if len(y) > budget:
            break
        # Price a forest with the previous round's actual non-perfect choices. An exact hard budget
        # computes the best complement, including when the price would leave words on the table.
        from native_block_slack import exact
        room = min(budget - len(y), first - sum(i < first for i in paid))
        cost, selected, lower, _ = exact(jobs, room, paid | y)
        require(cost == lower, "an open aligned subproblem cannot certify its conditional optimum")
        rounds.append((len(y), cost))
        if cost >= value:
            break
        feasible = selected | y
        value = cost
    require(bound <= denominator * value and value == jobs.cost(paid | feasible), "invalid global full-native bounds")
    return bound, value, feasible, dict(paths=len(paths), ragged_words=len(fringe),
                                       direct_aligned_words=len(aligned), rounds=rounds)
