"""Exact static multi-key Merkle layout by bounded-integer ranked subset convolution."""

from dataclasses import dataclass
from functools import cache


@dataclass(frozen=True)
class Layout:
    shape: object
    classes: int
    joins: int
    siblings: int


def transform(values, *, inverse=False):
    """Subset zeta transform or its Möbius inverse, in place over signed integers."""
    step = 1
    while step < len(values):
        for base in range(0, len(values), 2 * step):
            for i in range(base + step, base + 2 * step):
                if inverse:
                    values[i] -= values[i - step]
                else:
                    values[i] += values[i - step]
        step *= 2


def product_of_rank(columns, rank, offsets, origin, width):
    """Ranked product before inversion. columns[j] already holds a zeta transform."""
    terms = [0] * len(columns[1])
    for i in range(1, (rank + 1) // 2):
        left, right = columns[i], columns[rank-i]
        shift = width*(offsets[i]+offsets[rank-i]-origin)+1
        terms = [old + ((a*b) << shift) for old, a, b in zip(terms, left, right)]
    if rank % 2 == 0:
        middle = columns[rank//2]
        shift = width*(2*offsets[rank//2]-origin)
        terms = [old + ((a*a) << shift) for old, a in zip(terms, middle)]
    return terms


def balanced(keys):
    if len(keys) == 1:
        return keys[0]
    n = len(keys) // 2
    return balanced(keys[:n]), balanced(keys[n:])


def optimize(activity, weights, *, births=None, all_live_first=False):
    """Map integer keys to bitsets of changed batches. None births means all keys already exist.

    With explicit births, -1 marks a preinstalled key and len(weights) one permanently unavailable.
    Every other birth is that key's first change. Integer weights price each issued batch.
    With all_live_first, minimize the all-present control, then minimize its actual issued cost among ties.
    Arithmetic is pseudo-polynomial in the sum of the supplied integer weights.
    """
    weights = tuple(weights)
    m, full = len(weights), (1 << len(weights)) - 1
    if any(type(w) is not int or w < 0 for w in weights):
        raise ValueError("expected nonnegative integer observation weights")
    if births is not None and set(births) != set(activity):
        raise ValueError("missing or extra birth")
    if not activity:
        return Layout(None, 0, 0, 0)
    groups = {}
    for key, mask in activity.items():
        if type(key) is not int or type(mask) is not int or not 0 <= mask <= full:
            raise ValueError("invalid key or activity signature")
        birth = -1 if births is None else births[key]
        first = (mask & -mask).bit_length() - 1 if mask else m
        if type(birth) is not int or birth not in (-1, first):
            raise ValueError("invalid first visible release")
        groups.setdefault((mask, birth), []).append(key)
    members = [sorted(keys) for keys in groups.values()]
    signatures = list(groups)
    r = len(groups)
    n = 1 << r
    rank = [s.bit_count() for s in range(n)]
    by_rank = [[] for _ in range(r+1)]
    union, first = [0] * n, [m] * n
    for s in range(1, n):
        bit = s & -s
        sig, birth = signatures[bit.bit_length()-1]
        union[s] = union[s ^ bit] | sig
        first[s] = min(first[s ^ bit], birth)
        by_rank[rank[s]].append(s)
    unit = all(x == 1 for x in weights)
    @cache
    def weight(mask):
        if unit:
            return mask.bit_count()
        return sum(w for i, w in enumerate(weights) if mask >> i & 1)

    bounds = sorted({b for _, b in signatures})
    future = {b: full ^ ((1 << max(0, b)) - 1) for b in bounds}
    primary = 1 + (r-1) * sum(weights) if all_live_first else 0
    def join_price(s, bound):
        return primary * weight(union[s]) + weight(union[s] & future[bound])
    # A coefficient of the exact disjoint product counts at most 2^r ordered pairs.
    # Reserve r+1 bits per cost so carries never alter the lowest occupied cost.
    width = r + 1
    costs = [None] * n
    for s in by_rank[1]:
        costs[s] = 0
    offsets = [0] * (r+1)
    columns = {b: [None] * r for b in bounds}
    for k in range(1, r + 1):
        if k >= 2:
            origin = min(offsets[i]+offsets[k-i] for i in range(1,k))
            previous = None
            for b in bounds:
                current = product_of_rank(columns[b], k, offsets, origin, width)
                # Subtract before inversion to retain precisely the pairs with max birth b.
                if previous is None:
                    exact = current.copy()
                else:
                    exact = [x - y for x, y in zip(current, previous)]
                previous = current
                transform(exact, inverse=True)
                for s in by_rank[k]:
                    value = exact[s]
                    if value:
                        if value < 0:
                            raise ArithmeticError("negative disjoint coefficient")
                        best_parts = origin + ((value & -value).bit_length() - 1) // width
                        cost = best_parts + join_price(s, b)
                        if costs[s] is None or cost < costs[s]:
                            costs[s] = cost
        if k == r:
            break
        # The ranked product restores both offsets. Only the spread within a layer needs encoding.
        offsets[k] = min(costs[s] for s in by_rank[k])
        for b in bounds:
            coefficients = [0] * n
            for s in by_rank[k]:
                if first[s] <= b:
                    coefficients[s] = 1 << (width * (costs[s]-offsets[k]))
            transform(coefficients)
            columns[b][k] = coefficients

    def recover(s):
        if not s & (s-1):
            return balanced(members[s.bit_length()-1])
        left = (s-1) & s
        while left:
            right = s ^ left
            b = max(first[left], first[right])
            if costs[left] + costs[right] + join_price(s, b) == costs[s]:
                return recover(left), recover(right)
            left = (left-1) & s
        raise ArithmeticError("optimal split not found")

    inside_classes = sum((len(g)-1) * weight(mask) for g, (mask, _) in zip(members, signatures))
    joins = (costs[-1] % primary if all_live_first else costs[-1]) + inside_classes
    active_minus_one = sum(weight(v) for v in activity.values()) - weight(union[-1])
    return Layout(recover(n - 1), r, joins, joins - active_minus_one)


def directed_arborescence(terminals, dimensions):
    """Reconstruct an optimal directed, unweighted hypercube arborescence rooted at zero."""
    terminals = tuple(terminals)
    if type(dimensions) is not int or dimensions < 0 or any(type(x) is not int or x < 0 or x >> dimensions
                                                            for x in terminals):
        raise ValueError("invalid directed cube")
    full = (1 << dimensions)-1
    layout = optimize({i: full ^ mask for i, mask in enumerate(terminals)}, [1] * dimensions)
    if layout.shape is None:
        return ()
    parent = {}
    def path(ancestor, child):
        added = child ^ ancestor
        while added:
            bit = added & -added
            vertex = ancestor | bit
            parent.setdefault(vertex, ancestor)
            ancestor = vertex
            added ^= bit
    def bottom(shape):
        if type(shape) is int:
            return terminals[shape]
        a, b = map(bottom, shape)
        meet = a & b
        path(meet, a)
        path(meet, b)
        return meet
    root = bottom(layout.shape)
    path(0, root)
    used = {}
    for node in terminals:
        while node and node not in used:
            previous = parent[node]
            used[node] = previous
            node = previous
    if len(used) != layout.siblings + root.bit_count():
        raise ArithmeticError("constructed arborescence has incorrect cost")
    return tuple(sorted((previous, node) for node, previous in used.items()))
