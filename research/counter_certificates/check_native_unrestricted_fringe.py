"""Compare every arbitrary native location, including the genuine dated non-perfect operands."""

from itertools import combinations
from random import Random

from check_native_complete_block_cache import chronology
from native_point_cache_gain import Jobs
from native_forest_separator import optimize
from native_unrestricted_fringe import unrestricted


def check():
    rng = Random(8463)
    cases = 0
    for n in range(3, 15):
        for dates in ([n], sorted({n, *range(3, n, 3)})):
            children, roots, _ = chronology(dates)
            weights = [rng.randint(1, 6) for _ in children]
            jobs = Jobs(children, roots, weights=weights, scale_points=True)
            for leaves in (True, False):
                candidates = [i for i, cs in enumerate(children) if i not in roots and (leaves or cs)]
                for budget in range(min(4, len(candidates) + 1)):
                    oracle = min(jobs.cost(set(roots) | set(words))
                                 for words in combinations(candidates, budget))
                    value, _, _ = unrestricted(jobs, budget, roots, leaves=leaves)
                    assert value == oracle
                    value, _, _ = optimize(jobs, budget, roots, leaves=leaves)
                    assert value == oracle
                    cases += 1
                guard = {i for i in candidates if rng.randrange(3) == 0}
                live = sorted(set(candidates) - guard)
                for budget in range(min(4, len(live) + 1)):
                    oracle = min(jobs.cost(set(roots) | guard | set(words)) for words in combinations(live, budget))
                    assert optimize(jobs, budget, set(roots) | guard, leaves=leaves)[0] == oracle
                    cases += 1
    print(cases, "all-native arbitrary-location quotas matched exhaustive choices")


if __name__ == "__main__":
    check()
