"""Exact native chronological storage bounds by conditioning on dated right-fringe hashes."""

from itertools import combinations

from native_block_slack import exact
from native_complete_block_cache import forest_problem
from packed_digit_runs import require


def unrestricted(jobs, budget, prepaid=(), *, leaves=True):
    prepaid = set(prepaid)
    complete, _, _, _, _ = forest_problem(jobs, prepaid)
    fringe = [v for v, aligned in enumerate(complete) if not aligned and v not in prepaid]
    available = sum(aligned and v not in prepaid and (leaves or bool(jobs.child[v]))
                    for v, aligned in enumerate(complete))
    require(type(budget) is int and budget >= 0, "invalid total word budget")
    best_cost = jobs.cost(prepaid)
    best = set()
    branches = []
    for size in range(min(len(fringe), budget) + 1):
        for chosen in combinations(fringe, size):
            cost, aligned, proof, stats = exact(jobs, min(available, budget - size),
                                                prepaid | set(chosen), leaves=leaves)
            require(proof == cost, "conditional forest returned an open certificate")
            if cost < best_cost:
                best_cost = cost
                best = aligned | set(chosen)
            branches.append(dict(fringe=list(chosen), native_cost=str(cost), conditional_words=len(aligned),
                                 price_num=str(stats.get("price_num", 0)), price_den=str(stats.get("price_den", 1))))
    require(len(best) <= budget and best_cost == jobs.cost(prepaid | best),
            "unrestricted native optimum changed after merging the physical words")
    return best_cost, best, branches
