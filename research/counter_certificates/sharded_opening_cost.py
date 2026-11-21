"""Exact epoch-sharing costs for a Merkle shard path followed by unequal KZH digit arrays."""

from functools import cache
from math import comb


def occupancies(bits,updates):
    if type(bits) is not int or bits < 0 or type(updates) is not int or not 1 <= updates <= 1 << bits:
        raise ValueError("invalid address capacity or distinct batch")
    size = 1 << bits
    total = comb(size,updates)
    affected,singletons = [],[]
    for depth in range(bits+1):
        groups = 1 << depth
        capacity = size//groups
        affected.append(groups*(total-comb(size-capacity,updates)))
        singletons.append(size*comb(size-capacity,updates-1))
    return total,affected,singletons


def optimum(prices,budget):
    """Return numerator, shard bits and PCS digit widths, including current evaluation cells."""
    costs = tuple(prices)
    v = len(costs)-1
    if v < 0 or type(budget) is not int or budget < v or any(type(x) is not int or x < 0 for x in costs):
        raise ValueError("invalid prefix prices or insufficient lookup budget")
    @cache
    def local(depth,left):
        if depth == v:
            return costs[v],()
        best = None
        for d in range(1,min(v-depth,left.bit_length()-1)+1):
            price = 1 << d
            if price > left: break
            suffix = local(depth+d,left-price)
            if suffix is not None:
                candidate = costs[depth]+suffix[0],(d,*suffix[1])
                if best is None or candidate < best:
                    best = candidate
        return best
    try:
        best = None
        global_price = 0
        for shards in range(v+1):
            row = local(shards,budget-shards)
            if row is not None:
                candidate = global_price+row[0],shards,row[1]
                if best is None or candidate < best:
                    best = candidate
            global_price += costs[shards]
        return best
    finally:
        local.cache_clear()
