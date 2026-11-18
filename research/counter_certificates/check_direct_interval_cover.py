"""Compare the online certificate planner with exhaustive overlapping set cover."""

import json
import random
from itertools import product
from math import inf
from unittest import TestCase

from direct_interval_cover import PrefixCovers


def check():
    graphs = 0
    for choices in product(*(range(1, 1 << end) for end in range(1, 5))):
        for exponent in range(3):
            costs = {0: 0}
            built = set()
            planner = PrefixCovers()
            for end, bits in enumerate(choices, 1):
                offers = []
                for start in range(end):
                    if bits & (1 << start):
                        price = (1 + (end-start-1).bit_length())**exponent
                        interval = ((1 << end)-1) ^ ((1 << start)-1)
                        for subset, old in list(costs.items()):
                            key = subset | interval
                            costs[key] = min(costs.get(key, inf), old + price)
                        offers.append((start, price))
                        built.add((start, end, price))
                optimum = costs[(1 << end)-1]
                assert planner.append(offers) == optimum
                cover = planner.cover(end)
                assert sum(use.price for use in cover) == optimum
                at = 0
                for use in cover:
                    assert use.certified_start <= at == use.covered_start < use.end
                    assert (use.certified_start, use.end, use.price) in built
                    at = use.end
                assert at == end
            graphs += 1

    planner = PrefixCovers()
    planner.append([(0, 8)])
    planner.append([(0, 1)])
    assert planner.append([(1, 2)]) == 3
    assert [(u.certified_start, u.covered_start, u.end) for u in planner.cover(3)] == [(0,0,2),(1,2,3)]
    planner = PrefixCovers()
    assert planner.append([]) == inf
    with TestCase().assertRaises(ValueError):
        planner.cover(1)
    assert planner.append([(0, 17)]) == 17
    with TestCase().assertRaises(ValueError):
        planner.append([(0, 5), (3, 1)])
    assert len(planner.cost) == 3
    rng = random.Random(61177)
    for end in range(3, 513):
        offers = [(rng.randrange(end), rng.randrange(100)) for _ in range(10)]
        want = min(min(planner.cost[a:end])+price for a, price in offers)
        assert planner.append(offers) == want
    return {'exhaustive_graph_price_pairs': graphs, 'random_prefixes': 510}


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
