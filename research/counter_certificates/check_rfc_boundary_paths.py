"""Check the inclusion/consistency work reduction against original RFC proof fields and hashes."""

import argparse
from bisect import bisect_left
from collections import Counter
from itertools import combinations
from math import comb

from ct_cold_disclosure import TreeHash, visit
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


class Coordinates:
    """Use logical coordinates as field values, including when original record bytes repeat."""

    def __init__(self, n):
        self.n = n

    def subroot(self, start, width):
        return start, width


def boundary(cut, old, leaf):
    """Fold a held last-leaf path into SUBPROOF and reverse it with only local block reads."""
    point = inclusion_path(cut, old - 1)
    prior = consistency_path(cut, old)
    if old == cut.n:
        assert prior == ()
        return len(point), 0
    width = old & -old
    height = width.bit_length() - 1
    carries_seed = old != width
    seed = leaf
    if carries_seed:
        for sibling in point[:height]:
            seed = TreeHash.join(sibling, seed)
    assert ((seed,) if carries_seed else ()) + point[height:] == prior

    # The rightmost leaf of this aligned block has a left sibling at every height.
    bottom = tuple(cut.subroot(old - (2 << h), 1 << h) for h in range(height))
    assert bottom + prior[int(carries_seed):] == point
    geom = Coordinates(cut.n)
    expected = inclusion_path(geom, old - 1)[height:]
    prefix = ((old - width, width),) if carries_seed else ()
    assert prefix + expected == consistency_path(geom, old)
    return len(point), len(prior)


def all_sizes(limit):
    archive = Directory(TreeHash, True)
    leaves = []
    roots = [TreeHash.empty]
    for i in range(limit):
        leaves.append(TreeHash.leaf(bytes([i % 17])))
        archive.append_leaf(leaves[-1])
        roots.append(archive.root())
    count = 0
    for n in range(1, limit + 1):
        cut = archive.at(n)
        geometry = Coordinates(n)
        point_fields = Counter()
        consistency_fields = Counter()
        total_depth = total_consistency = 0
        for m in range(1, n + 1):
            point, consistency = boundary(cut, m, leaves[m-1])
            verify_inclusion(n, m-1, leaves[m-1], cut.root, inclusion_path(cut, m-1))
            verify_consistency(m, n, roots[m], cut.root, consistency_path(cut, m))
            point_fields.update(inclusion_path(geometry, m-1))
            consistency_fields.update(consistency_path(geometry, m))
            total_depth += point
            total_consistency += consistency
            count += 1
        assert total_depth - total_consistency == (n-1).bit_length()
        prefixes = Counter({(0, 1 << h): 1 for h in range((n-1).bit_length())})
        assert point_fields == consistency_fields + prefixes
    return count


def uniform_frontiers(limit=12):
    """A child contributes iff the sample misses the child and meets its parent."""
    count = 0
    for n in range(1, limit + 1):
        edges = []
        for i in range(n):
            start, width = i, 1
            for other, span in inclusion_path(Coordinates(n), i):
                first, size = min(start, other), width + span
                edges.append((start, width, first, size))
                start, width = first, size
        edges = sorted(set(edges))
        for r in range(1, n + 1):
            actual = 0
            for subset in combinations(range(n), r):
                fields = []
                visit(n, [(i, i+1) for i in subset], lambda a, w: fields.append((a, w)),
                      lambda _: None, lambda _a, _b: None)
                def touched(a, w):
                    j = bisect_left(subset, a)
                    return j < r and subset[j] < a+w
                forced = {(a, w) for a, w, b, z in edges if not touched(a, w) and touched(b, z)}
                assert len(fields) == len(forced) and set(fields) == forced
                actual += len(fields)
                count += 1
            assert actual == sum(comb(n-w, r) - comb(n-z, r) for _, w, _, z in edges)
    return count


def issued_boundaries(case):
    from check_version_page_service import load

    _, dates, rows, tree, _, signed_size, _ = load(case)
    pairs = off_calendar = 0
    for end, size in enumerate(dates):
        cut = tree.at(size)
        older = set(dates[:end+1])
        for old in sorted(older | {1, max(1, size-1), 1 + size//3}):
            leaf = TreeHash.leaf(rows[old-1])
            boundary(cut, old, leaf)
            verify_consistency(old, size, tree.at(old).root, cut.root, consistency_path(cut, old))
            pairs += int(old in older)
            off_calendar += int(old not in older)
    assert pairs == len(dates) * (len(dates)+1) // 2
    return dict(source=case, signed_size=signed_size, issued_sizes=len(dates),
                positive_size_pairs=pairs, additional_boundaries=off_calendar)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", type=int, default=128)
    parser.add_argument("--source", choices=("sabre", "argon", "go49152", "go"))
    args = parser.parse_args()
    if args.source:
        from pathlib import Path
        from check_matched_vindex_pages import save_report
        result = issued_boundaries(args.source)
        save_report(Path("tmp/splitmt-native-history-2026-11-29") / (args.source + "-boundary.json"), result)
        print(result)
    else:
        print(all_sizes(args.sizes), "genuine boundary pairs and", uniform_frontiers(), "compact subsets")
