"""Independent raw-byte paths, exhaustive cache layouts, and version accounting."""

import hashlib
import unittest
from functools import lru_cache

from model import (Archive, contracted_costs, make_tree, optimal_layer_reads,
                   perfect_tree, verify_path)


COUNTS = {
    "perfect_layouts": 0,
    "nonperfect_and_perfect_shape_layouts": 0,
    "binary_shapes": 0,
    "snapshot_path_checks": 0,
    "integer_bound_checks": 0,
    "gap_compositions": 0,
    "fresh_updates": 0,
    "archived_path_checks": 0,
}


def reference(shape, values):
    """Recursive byte oracle; does not use model node IDs or hashing helpers."""
    cursor = 0

    def visit(part):
        nonlocal cursor
        if part is None:
            value = values[cursor]
            cursor += 1
            return hashlib.sha256(b"\x00" + value).digest(), [()]
        left, left_paths = visit(part[0])
        right, right_paths = visit(part[1])
        root = hashlib.sha256(b"\x01" + left + right).digest()
        paths = ([path + (right,) for path in left_paths]
                 + [path + (left,) for path in right_paths])
        return root, paths

    result = visit(shape)
    if cursor != len(values):
        raise ValueError("oracle value count mismatch")
    return result


def perfect_shape(height):
    if height == 0:
        return None
    return perfect_shape(height - 1), perfect_shape(height - 1)


@lru_cache(None)
def shapes(leaves):
    if leaves == 1:
        return (None,)
    return tuple((left, right) for split in range(1, leaves)
                 for left in shapes(split) for right in shapes(leaves - split))


def subsets(items):
    for mask in range(1 << len(items)):
        yield frozenset(item for bit, item in enumerate(items) if mask & (1 << bit))


class CacheTests(unittest.TestCase):
    def check_bounds(self, tree, cached, costs):
        n = len(tree.leaves)
        depth, reads = max(costs.depths), max(costs.reads)
        self.assertGreaterEqual((depth + reads) ** depth, n * depth ** depth)
        depth_sum, read_sum = sum(costs.depths), sum(costs.reads)
        # (1 + Rbar / Dbar)^Dbar >= n, raised to the nth power.
        self.assertGreaterEqual((depth_sum + read_sum) ** depth_sum,
                                n ** n * depth_sum ** depth_sum)
        weighted = sum(tree.spans[node][1] - tree.spans[node][0] for node in cached)
        self.assertEqual(weighted, depth_sum - n)
        self.assertTrue(all(degree >= 2 for _, degree in costs.degrees))
        COUNTS["integer_bound_checks"] += 2

    def check_layout(self, tree, values, expected, cached):
        archive = Archive(tree, values, cached)
        self.assertEqual(archive.roots[0], expected[0])
        costs = contracted_costs(tree, cached)
        self.check_bounds(tree, cached, costs)
        for position, value in enumerate(values):
            proof, work = archive.prove(0, position)
            self.assertEqual(proof, expected[1][position])
            self.assertTrue(verify_path(tree, position, value, proof, expected[0]))
            self.assertEqual(work.terminal_reads, costs.reads[position])
            self.assertEqual(work.parent_hashes, costs.reads[position] - len(proof))
            self.assertEqual(work.path_steps, len(proof))
            self.assertEqual(work.version_comparisons, work.terminal_reads)
            COUNTS["snapshot_path_checks"] += 1

    def test_every_cache_subset_of_perfect_trees(self):
        for height in range(1, 5):
            tree = perfect_tree(height)
            values = [b"initial:" + i.to_bytes(4, "big") for i in range(1 << height)]
            expected = reference(perfect_shape(height), values)
            for cached in subsets(tree.proper_internal):
                self.check_layout(tree, values, expected, cached)
                COUNTS["perfect_layouts"] += 1

    def test_every_small_ordered_shape_and_cache_subset(self):
        for leaves in range(2, 8):
            values = [b"shape:" + i.to_bytes(4, "big") for i in range(leaves)]
            for shape in shapes(leaves):
                tree = make_tree(shape)
                expected = reference(shape, values)
                COUNTS["binary_shapes"] += 1
                for cached in subsets(tree.proper_internal):
                    self.check_layout(tree, values, expected, cached)
                    COUNTS["nonperfect_and_perfect_shape_layouts"] += 1

    def test_balanced_gaps_are_exact_layer_optima(self):
        for height in range(1, 17):
            minima = {}
            for layers in subsets(tuple(range(1, height))):
                boundaries = (0,) + tuple(sorted(layers)) + (height,)
                gaps = tuple(b - a for a, b in zip(boundaries, boundaries[1:]))
                by_gap = sum((1 << gap) - 1 for gap in gaps)
                # Direct expansion of a sibling subtree, from bottom upward.
                subtree_reads = 1
                by_expansion = subtree_reads
                for level in range(1, height):
                    subtree_reads = 1 if level in layers else 2 * subtree_reads
                    by_expansion += subtree_reads
                self.assertEqual(by_gap, by_expansion)
                bands = len(gaps)
                minima[bands] = min(minima.get(bands, by_gap), by_gap)
                COUNTS["gap_compositions"] += 1
            for bands, best in minima.items():
                self.assertEqual(best, optimal_layer_reads(height, bands))
                if height % bands == 0:
                    self.assertEqual((bands + best) ** bands,
                                     (1 << height) * bands ** bands)

    def test_retained_versions_and_all_historical_paths(self):
        tree, shape = perfect_tree(3), perfect_shape(3)
        order = (3, 0, 7, 2, 6, 1, 5, 4)
        for cached in subsets(tree.proper_internal):
            values = [b"version:0:" + bytes([i]) for i in range(8)]
            archive = Archive(tree, values, cached)
            snapshots = [list(values)]
            retained_writes = 0
            for version, position in enumerate(order + tuple(reversed(order)), 1):
                values[position] = b"version:" + version.to_bytes(4, "big") + bytes([position])
                work = archive.update(position, values[position])
                expected_writes = sum(start <= position < end
                                      for start, end in (tree.spans[node] for node in cached))
                self.assertEqual(work.cached_versions, expected_writes)
                self.assertEqual((work.leaf_versions, work.root_versions, work.parent_hashes),
                                 (1, 1, 3))
                self.assertEqual(work.leaf_hash_bytes, len(values[position]) + 1)
                retained_writes += work.cached_versions
                snapshots.append(list(values))
                COUNTS["fresh_updates"] += 1
            weighted = sum(tree.spans[node][1] - tree.spans[node][0] for node in cached)
            self.assertEqual(retained_writes, 2 * weighted)
            self.assertEqual(archive.retained_counts(), {
                "leaf_versions": 24, "cached_versions": len(cached) + 2 * weighted,
                "root_versions": 17, "ephemeral_hashes": 15,
            })
            costs = contracted_costs(tree, cached)
            for version, old_values in enumerate(snapshots):
                root, paths = reference(shape, old_values)
                self.assertEqual(archive.roots[version], root)
                for position, value in enumerate(old_values):
                    proof, work = archive.prove(version, position)
                    self.assertEqual(proof, paths[position])
                    self.assertTrue(verify_path(tree, position, value, proof, root))
                    self.assertEqual(work.terminal_reads, costs.reads[position])
                    self.assertEqual(work.parent_hashes, work.terminal_reads - 3)
                    self.assertLessEqual(work.version_comparisons,
                                         work.terminal_reads * len(snapshots).bit_length())
                    self.assertGreaterEqual(work.version_comparisons, work.terminal_reads)
                    COUNTS["archived_path_checks"] += 1

    def test_invalid_arguments_tampering_and_single_leaf(self):
        tree = perfect_tree(3)
        values = [bytes([i]) for i in range(8)]
        archive = Archive(tree, values, {tree.proper_internal[0]})
        archive.update(3, b"replacement")
        proof, _ = archive.prove(0, 3)
        root = archive.roots[0]
        self.assertFalse(verify_path(tree, 3, b"replacement", proof, root))
        self.assertFalse(verify_path(tree, 3, values[3], proof, archive.roots[1]))
        for index, digest in enumerate(proof):
            tampered = list(proof)
            tampered[index] = bytes([digest[0] ^ 1]) + digest[1:]
            self.assertFalse(verify_path(tree, 3, values[3], tampered, root))
        for bad in (proof[:-1], proof + (b"x" * 32,), (b"x",) + proof[1:]):
            self.assertFalse(verify_path(tree, 3, values[3], bad, root))
        self.assertFalse(verify_path(tree, 8, values[3], proof, root))
        for cached in ({tree.root}, {tree.leaves[0]}, {-1}):
            with self.assertRaises(ValueError):
                Archive(tree, values, cached)
        for version, position in ((-1, 0), (2, 0), (0, -1), (0, 8)):
            with self.assertRaises(ValueError):
                archive.prove(version, position)
        for position in (-1, 8):
            with self.assertRaises(ValueError):
                archive.update(position, b"invalid")
        self.assertEqual(len(archive.roots), 2)
        for height, bands in ((0, 0), (4, 0), (4, 5)):
            with self.assertRaises(ValueError):
                optimal_layer_reads(height, bands)
        single = perfect_tree(0)
        one = Archive(single, [b"one"], set())
        one.update(0, b"two")
        empty, work = one.prove(0, 0)
        self.assertEqual(empty, ())
        self.assertEqual(work.terminal_reads + work.parent_hashes, 0)
        self.assertTrue(verify_path(single, 0, b"one", empty, one.roots[0]))
        self.assertFalse(verify_path(single, 0, b"two", empty, one.roots[0]))


if __name__ == "__main__":
    unittest.main()
