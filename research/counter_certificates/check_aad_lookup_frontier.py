"""Output-sensitive forest costs in the CCS 2019 authors' AAD lookup format."""

import argparse
import csv
from functools import cache
from itertools import combinations
import json
from pathlib import Path


@cache
def tree_cost(height, values, spread):
    """Hash siblings, internal on-path nodes, and forest bytes excluding returned values."""
    if not values:
        return 0, 0, 0
    if not height:
        return 0, 0, 64
    internal = 0
    for depth in range(1, height):
        capacity = 1 << (height-depth)
        internal += min(1 << depth, values) if spread else (values+capacity-1)//capacity
    siblings = 2+internal-values
    return siblings, internal, 64*values + 32*siblings + 128*internal


@cache
def forest_extrema(n, values):
    # Convolve independently feasible output allocations in the actual binary forest.
    low = {0: 0}
    high = {0: 0}
    single = set()
    for h in range(n.bit_length()):
        if not n & (1 << h):
            continue
        single.add(tree_cost(h, 1, True)[2])
        minima, maxima = {}, {}
        for used in low:
            for take in range(1+min(values-used, 1 << h)):
                total = used+take
                lower = low[used]+tree_cost(h, take, False)[2]
                upper = high[used]+tree_cost(h, take, True)[2]
                minima[total] = min(lower, minima.get(total, lower))
                maxima[total] = max(upper, maxima.get(total, upper))
        low, high = minima, maxima
    return low[values], high[values], single


def count_paths(height, positions):
    # Copy a path for each value, preserving an existing on-path node when
    # a later path encounters it as a sibling. Nodes use binary heap addresses.
    if not positions:
        return 0, 0, 0
    paths, siblings = set(), set()
    for index in positions:
        node = (1 << height)+index
        while node > 1:
            paths.add(node)
            siblings.add(node ^ 1)
            node //= 2
    siblings.difference_update(paths)
    inner = sum(node < 1 << height for node in paths)
    return len(siblings), inner, 64*len(positions) + 32*len(siblings) + 128*inner


def reverse_order(height):
    order = [0]
    for _ in range(height):
        order = [2*x for x in order] + [2*x+1 for x in order]
    return order


def check_geometry():
    subsets = extremizers = 0
    for h in range(5):
        n = 1 << h
        for u in range(n+1):
            costs = [count_paths(h, selected) for selected in combinations(range(n), u)]
            assert min(costs) == tree_cost(h, u, False)
            assert max(costs) == tree_cost(h, u, True)
            subsets += len(costs)
    for h in range(11):
        n = 1 << h
        order = reverse_order(h)
        for u in range(n+1):
            assert count_paths(h, order[:u]) == tree_cost(h, u, True)
            assert count_paths(h, range(u)) == tree_cost(h, u, False)
            if u and not u & (u-1):
                assert tree_cost(h, u, True)[0] == u*(h-u.bit_length()+1)
            extremizers += 2
    return dict(exhaustive_subsets=subsets, extremizers=extremizers)


def check_published(directory):
    files = sorted(directory.glob("aad-memb-proof-*.csv"))
    if not files:
        raise ValueError("expected the authors' worst-case membership CSVs")
    count = singletons = 0
    for path in files:
        with path.open(newline="") as stream:
            for row in csv.DictReader(stream):
                n, u = int(row["dictSize"]), int(row["numValues"])
                size = int(row["forestBytes"])
                assert size+int(row["frontierBytes"]) == int(row["totalBytes"])
                low, high, single = forest_extrema(n, u)
                assert low <= size <= high
                if u == 1:
                    assert size in single
                    singletons += 1
                count += 1
    return dict(files=len(files), rows=count, exact_singleton_shapes=singletons)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--published", type=Path)
    args = parser.parse_args()
    result = check_geometry()
    if args.published:
        result["published_sizes"] = check_published(args.published)
    print(json.dumps(result, sort_keys=True))
