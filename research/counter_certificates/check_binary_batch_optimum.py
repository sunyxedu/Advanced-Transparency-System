"""Verify minimax batch costs against independently enumerated binary trees and RFC roots."""

from functools import cache
from itertools import combinations
import json

from binary_batch_cost import minimax_internal_hashes
from ct_cold_disclosure import TreeHash, visit
from ct_publication_cost import Heads, internal_hashes
from rank_page_cover import split_size
from rfc_catalog_query import inclusion_path, verify_inclusion


@cache
def shapes(n):
    if n == 1:
        return (None,)
    return tuple((left, right) for i in range(1, n)
                 for left in shapes(i) for right in shapes(n - i))


@cache
def costs(tree):
    """Direct dynamic program over all legal allocations of the queried leaves."""
    if tree is None:
        return (0, 0)
    left, right = map(costs, tree)
    answer = [0]
    for k in range(1, len(left) + len(right) - 1):
        first = max(0, k - len(right) + 1)
        last = min(k, len(left) - 1)
        answer.append(1 + max(left[i] + right[k - i] for i in range(first, last + 1)))
    return tuple(answer)


def masks_and_depths(tree):
    masks, depths = [], []

    def descend(node, depth):
        if node is None:
            index = len(depths)
            depths.append(depth)
            return 1 << index
        mask = descend(node[0], depth + 1) | descend(node[1], depth + 1)
        masks.append(mask)
        return mask

    descend(tree, 0)
    return masks, depths


@cache
def rfc_tree(size):
    if size == 1:
        return None
    left = split_size(size)
    return rfc_tree(left), rfc_tree(size - left)


def exhaustive():
    trees = subsets = optimal_trees = 0
    for n in range(1, 11):
        target = (0,) + tuple(minimax_internal_hashes(n, k) for k in range(1, n + 1))
        assert costs(rfc_tree(n)) == target
        for tree in shapes(n):
            trees += 1
            profile = costs(tree)
            masks, depths = masks_and_depths(tree)
            assert all(a >= b for a, b in zip(profile, target, strict=True))
            if profile == target:
                optimal_trees += 1
                assert min(depths) >= (n - 1).bit_count()
            if n <= 8:
                maxima = [0] * (n + 1)
                for chosen in range(1, 1 << n):
                    work = sum(bool(chosen & mask) for mask in masks)
                    k = chosen.bit_count()
                    maxima[k] = max(maxima[k], work)
                subsets += (1 << n) - 1
                assert tuple(maxima) == profile
    return dict(ordered_trees=trees, literal_subsets=subsets, jointly_optimal_trees=optimal_trees)


def hash_checks():
    class Counted(TreeHash):
        calls = 0

        @classmethod
        def join(cls, left, right):
            cls.calls += 1
            return TreeHash.join(left, right)

    heads = Heads(Counted, retain=True)
    actual = [Counted.empty]
    for n in range(1, 1025):
        before = Counted.calls
        heads.append((n - 1).to_bytes(8, "big"))
        actual.append(heads.publish())
        assert Counted.calls - before == (n - 1).bit_count()
    publication_hashes = Counted.calls
    assert publication_hashes == internal_hashes(range(1, 1025)) == 5120

    openings = 0
    for n in range(1, 1025):
        cut = heads.directory.at(n)
        assert cut.root == actual[n]
        edge = inclusion_path(cut, n - 1)
        verify_inclusion(n, n - 1, heads.directory.layers[0][n - 1], actual[n], edge)
        assert len(edge) == (n - 1).bit_count()
        if n <= 12:
            for k in range(1, n + 1):
                maximum = 0
                for positions in combinations(range(n), k):
                    spans = [(i, i + 1) for i in positions]
                    before = Counted.calls
                    proved = visit(n, spans, cut.subroot, heads.directory.layers[0].__getitem__,
                                   Counted.join)
                    assert proved == actual[n]
                    maximum = max(maximum, Counted.calls - before)
                    openings += 1
                assert maximum == minimax_internal_hashes(n, k)
    return dict(rfc_heads=1024, historical_batch_openings=openings,
                sequential_publication_hashes=publication_hashes)


if __name__ == "__main__":
    print(json.dumps(exhaustive() | hash_checks(), sort_keys=True))
