"""Exact nonlinear advice checks on small binary native label spaces."""

from itertools import combinations
from math import log2
import json

from linear_native_advice import bits


def local_costs(fibre, x, width):
    """Minimum number of other coordinates that determines each bit at x."""
    costs = []
    for v in range(width):
        own = 1 << v
        # A witness must distinguish x from every other point of this fibre
        # that would give the opposite answer on the designated coordinate.
        conflict = [x ^ y for y in fibre if (x ^ y) & own]
        others = [i for i in range(width) if i != v]
        for size in range(width):
            found = False
            for group in combinations(others, size):
                mask = sum(1 << i for i in group)
                if all(mask & difference for difference in conflict):
                    costs.append(size)
                    found = True
                    break
            if found:
                break
        else:
            costs.append(None)
    return costs


def main():
    width = 3
    domain = 1 << width
    states = projections = short = 0
    for truth in range(1 << domain):
        groups = [set(bits(truth)), set(range(domain)) - set(bits(truth))]
        expected_locality_credit = 0.0
        for group in filter(None, groups):
            full_projections = []
            for size in range(1, width + 1):
                masks = (sum(1 << v for v in subset) for subset in combinations(range(width), size))
                full_projections.append(all(len({x & mask for x in group}) == 1 << size for mask in masks))
            for x in group:
                costs = local_costs(group, x, width)
                expected_locality_credit += sum(1 / (cost + 1) for cost in costs if cost is not None) / domain
                for q, full in enumerate(full_projections):
                    if full:
                        assert all(cost is None or cost > q for cost in costs)
                        projections += 1
                states += 1
        entropy = -sum((len(g)/domain) * log2(len(g)/domain) for g in groups if g)
        assert expected_locality_credit <= entropy + 1e-12
        short += abs(expected_locality_credit - entropy) < 1e-12
    print(json.dumps(dict(functions=1 << domain, independent_assignments=states,
                          full_projection_checks=projections, entropy_equalities=short)))


if __name__ == '__main__':
    main()
