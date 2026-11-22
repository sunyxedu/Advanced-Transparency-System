"""Check spatial-prefix accounting for authenticated partial-memory joins without timing."""

from functools import cache
from itertools import combinations, product
import json


def prefixes(addresses, bits):
    return {(depth, key >> (bits - depth)) for key in addresses for depth in range(bits)}


@cache
def patricia_nodes(keys):
    """Canonical symbolic addresses of every internal hash, independent of traversal order."""
    if len(keys) < 2:
        return frozenset()
    split_bit = 1 << ((keys[0] ^ keys[-1]).bit_length() - 1)
    split = next(i for i, key in enumerate(keys) if key & split_bit)
    return frozenset((keys,)) | patricia_nodes(keys[:split]) | patricia_nodes(keys[split:])


@cache
def ordered_shapes(n, fan_in):
    if n == 1:
        return ((),)
    shapes = []
    for arity in range(2, min(n, fan_in) + 1):
        for boundaries in combinations(range(1, n), arity - 1):
            sizes = (right - left for left, right in zip((0, *boundaries), (*boundaries, n)))
            shapes.extend(product(*(ordered_shapes(size, fan_in) for size in sizes)))
    return tuple(shapes)


def inspect(trace, shape, bits, *, disjoint=False):
    cursor = mixed = shared = 0
    fresh_branches = set()

    def check(node):
        nonlocal cursor, mixed, shared
        if not node:
            scope = trace[cursor]
            cursor += 1
            return scope
        children = [check(child) for child in node]
        scope = set.union(*children)
        child_prefixes = [prefixes(child, bits) for child in children]
        counts = {}
        for sites in child_prefixes:
            for p in sites:
                counts[p] = counts.get(p, 0) + 1
        shared += sum(count-1 for count in counts.values())
        num_mixed = sum(count > 1 for count in counts.values())
        mixed += num_mixed
        assert len(counts) == len(prefixes(scope, bits))
        if disjoint:
            nodes = patricia_nodes(tuple(sorted(scope)))
            inherited = frozenset().union(*(patricia_nodes(tuple(sorted(child))) for child in children))
            created = nodes - inherited
            assert len(created) == num_mixed
            assert fresh_branches.isdisjoint(created)
            fresh_branches.update(created)
        return scope

    total = check(shape)
    assert cursor == len(trace)
    assert shared == sum(len(prefixes(scope, bits)) for scope in trace) - len(prefixes(total, bits))
    if disjoint:
        assert mixed == len(fresh_branches)
    return mixed, shared


def rev(i, h):
    return int(format(i, f"0{h}b")[::-1], 2)


def exact_shapes():
    checked = 0
    minima = {}
    for n in range(1, 9):
        h = max(1, (n-1).bit_length())
        trace = [{rev(t, h)} for t in range(n)]
        for cap in (2, 3, 4):
            best = None
            for tree in ordered_shapes(n, cap):
                mixed, shared = inspect(trace, tree, h, disjoint=True)
                if cap == 2:
                    assert mixed == shared == n*h - sum(min(1 << j, n) for j in range(h))
                best = mixed if best is None else min(best, mixed)
                checked += 1
            if n == 8:
                minima[cap] = best
    return dict(hierarchies=checked, optimal_nodes_for_eight=minima)


def arbitrary_scopes():
    bits = 2
    subsets = tuple({i for i in range(4) if mask >> i & 1} for mask in range(16))
    checked = 0
    for scopes in product(subsets, repeat=3):
        for shape in ordered_shapes(3, 3):
            inspect(scopes, shape, bits)
            checked += 1
    return checked


def uniform_tree(size, arity):
    if size == 1:
        return ()
    assert size % arity == 0
    return (uniform_tree(size // arity, arity),) * arity


def balanced_arities():
    checks = []
    for r in (2, 4, 8, 16):
        for levels in range(1, 10):
            n = r**levels
            if n > 512:
                break
            h = n.bit_length() - 1
            work, _ = inspect([{rev(i, h)} for i in range(n)], uniform_tree(n, r), h, disjoint=True)
            assert work == n*levels - (n-1)//(r-1)
            checks.append((r, n, work))
    return checks


def temporal_discrepancies():
    """Independently count disagreements by chronological merges and by per-address multiproofs."""
    counts = 0
    for h in range(1, 5):
        n = 1 << h
        for pattern in range(1, 1 << n):
            active = {i for i in range(n) if pattern & (1 << i)}
            runs = sum(i - 1 not in active for i in active)
            per_depth = []
            for depth in range(h):
                length = n >> depth
                total = 0
                for start in range(0, n, length):
                    half = length // 2
                    left = bool(pattern & (((1 << half) - 1) << start))
                    right = bool(pattern & (((1 << half) - 1) << (start + half)))
                    total += left != right
                assert total <= min(1 << depth, 2*runs)
                per_depth.append(total)
            unary = len(prefixes(active, h)) - len(active) + 1
            assert sum(per_depth) == unary
            counts += 1
    return counts


def proof_cost(height, chosen, cached):
    """Literal inside-block hash evaluations, with free leaves and reusable saved digests."""
    target = (1 << height) + chosen

    def rebuild(node):
        if node in cached or node >= 1 << height:
            return 0
        return 1 + rebuild(2*node) + rebuild(2*node + 1)

    work = 0
    while target > 1:
        work += rebuild(target ^ 1)
        target //= 2
    return work


def historic_budget():
    tested = 0
    for h in range(1, 11):
        s = 1 << h
        for t in (0, 1, 2, 3, 5, 9, 16, 33):
            block_height = min(h, (t+1).bit_length()-1)
            skeleton = set(range(2, 1 << (h-block_height+1)))
            assert all(proof_cost(h, i, skeleton) <= t for i in range(s))
            hard_height = (4*(t+1)-1).bit_length()
            if hard_height <= h:
                b = 1 << hard_height
                assert all(proof_cost(hard_height, i, {1}) == b-1-hard_height > t for i in range(b))
            tested += 1
    return tested


if __name__ == "__main__":
    print(json.dumps(dict(arbitrary=arbitrary_scopes(), historical=historic_budget(), temporal=temporal_discrepancies(),
                          balanced=balanced_arities(), **exact_shapes()), sort_keys=True))
