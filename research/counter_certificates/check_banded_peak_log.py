"""Audit the batch bound, historic roots and prefix links without timing the implementations."""

from itertools import combinations
import json
from pathlib import Path
import sys

from banded_peak_log import Layout, Log, shape, verify_batch, verify_link
from binary_batch_cost import minimax_internal_hashes
from ct_cold_disclosure import TreeHash
from ct_publication_cost import internal_hashes
from rank_page_cover import Directory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "radix_delayed"))
from mmb_reference import reference as belt_tree


def cut_counts(block):
    """Number of maximal components of each allowed height, without materializing perfect subtrees."""
    if block.left is None:
        assert block.size.bit_count() == 1
        h = block.size.bit_length() - 1
        return tuple(1 << j for j in reversed(range(h + 1)))
    left, right = map(cut_counts, (block.left, block.right))
    return tuple(left[min(j, len(left) - 1)] + right[min(j, len(right) - 1)]
                 for j in range(max(len(left), len(right)))) + (1,)


def extra(n, counts):
    return max(value - (((n - 1) >> j) + 1) for j, value in enumerate(counts))


def all_partitions():
    cases = worst = 0
    for n in range(1, 1024):
        heights = [h for h in range(n.bit_length()) if n >> h & 1]
        for mask in range(1 << (len(heights) - 1)):
            boundaries = tuple(h for i, h in enumerate(heights[1:]) if mask >> i & 1)
            for forward in (False, True):
                counts = cut_counts(shape(Layout((0,) + boundaries, forward), n))
                excess = extra(n, counts)
                assert 0 <= excess <= (len(boundaries) if forward else 1)
                if not forward:
                    worst = max(worst, excess)
                cases += 1
    assert worst == 1
    return dict(peak_groupings=cases, maximum_backward_excess=worst)


def belt_comparison():
    for h in range(2, 65):
        tree = belt_tree((1 << h) - 1)
        n, depth = tree.size, 0
        while tree.height is None:
            tree = tree.left
            depth += 1
        assert depth + tree.height == 2 * h - 2
        assert depth + tree.height - minimax_internal_hashes(n, 1) == h - 2
    return dict(mountain_belt_heights=63)


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("accepted altered evidence")


def end_to_end():
    class Counted(TreeHash):
        calls = 0

        @classmethod
        def join(cls, left, right):
            cls.calls += 1
            return TreeHash.join(left, right)

    layouts = (Layout(), Layout((0, 2, 4)), Layout.growing(), Layout.growing(forward=True))
    logs = [Log(layout, domain=Counted) for layout in layouts]
    roots = [[TreeHash.empty] for _ in layouts]
    costs = [0] * len(logs)
    ordinary = Directory(TreeHash, True)
    raw = tuple(i.to_bytes(8, "big") for i in range(4096))
    for i, item in enumerate(raw, 1):
        ordinary.append_leaf(TreeHash.leaf(item))
        for j, log in enumerate(logs):
            before = Counted.calls
            roots[j].append(log.append(item))
            costs[j] += Counted.calls - before
        assert ordinary.root() == roots[0][i]
    assert costs[0] == internal_hashes(range(1, len(raw) + 1))

    # Exhaustive small requests and cross-format comparisons use roots retained before later appends.
    cases = links = changed = 0
    for j, (layout, log) in enumerate(zip(layouts, logs, strict=True)):
        for n in range(1, 13):
            for k in range(1, n + 1):
                largest = 0
                for indices in combinations(range(n), k):
                    values = tuple(raw[i] for i in indices)
                    evidence = log.prove_batch(n, indices)
                    verify_batch(layout, n, roots[j][n], indices, values, evidence)
                    largest = max(largest, len(evidence) + k - 1)
                    cases += 1
                assert largest <= minimax_internal_hashes(n, k) + (len(layout.starts) - 1 if layout.forward else 1)
        for n in (31, 43, 63, 71, 127, 255, 510, 1023, 2047, 4095, 4096):
            indices = (0, n // 3, n - 1)
            values = tuple(raw[i] for i in indices)
            siblings = log.prove_batch(n, indices)
            verify_batch(layout, n, roots[j][n], indices, values, siblings)
            reject(lambda: verify_batch(layout, n, roots[j][n], indices, values, siblings[:-1]))
            reject(lambda: verify_batch(layout, n, roots[j][n], indices, values, siblings + (siblings[0],)))
            reject(lambda: verify_batch(layout, n, roots[j][n], indices, (b"other", *values[1:]), siblings))
            reject(lambda: verify_batch(layout, n, roots[j][n], indices[::-1], values, siblings))
            if roots[j][n] != roots[0][n]:
                changed += 1
                reject(lambda: verify_batch(layout, n, roots[0][n], indices, values, siblings))
            cases += 1
        for i, old_layout in enumerate(layouts):
            for new in (*range(41), 255, 511, 1023, 4095):
                for old in sorted({0, new // 3, new // 2, max(0, new - 1), new}):
                    evidence = log.link(old, new, old_layout=old_layout)
                    verify_link(old_layout, old, roots[i][old], layout, new, roots[j][new], evidence)
                    if evidence:
                        reject(lambda: verify_link(old_layout, old, roots[i][old], layout, new,
                                                   roots[j][new], (b"x" * 32, *evidence[1:])))
                    links += 1
    assert changed
    return dict(historical_batch_openings=cases, verified_links=links, different_sample_heads=changed,
                heads_per_layout=len(raw), internal_hashes=dict(zip(("rfc", "small_bands", "backward", "forward"),
                                                                     costs, strict=True)))


if __name__ == "__main__":
    print(json.dumps(all_partitions() | belt_comparison() | end_to_end(), sort_keys=True))
