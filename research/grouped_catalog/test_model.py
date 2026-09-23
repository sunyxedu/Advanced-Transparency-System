import itertools
import random
import unittest
from dataclasses import replace
from hashlib import sha256

from model import (Catalog, GroupArchive, Proof, Record, Value, branch_address,
                   internal_hash, verify)


COUNTS = {"streams": 0, "selections": 0, "historical_roots": 0,
          "native_proofs": 0, "materialized_forest_cases": 0}


def reference_value(records, positions):
    """Flat scan oracle, independent of the archive's group hierarchy."""
    positions = list(positions)
    references = []
    for position in positions:
        record = records[position]
        wire = (b"record\x00" + record.key.to_bytes(8, "big")
                + position.to_bytes(8, "big")
                + len(record.payload).to_bytes(8, "big") + record.payload)
        references.append(sha256(wire).digest())
    return Value(len(positions), sha256(b"list\x00" + b"".join(references)).digest(),
                 positions[0], references[0], positions[-1], references[-1])


def closed_intervals(n):
    for height in range(n.bit_length()):
        size = 1 << height
        for start in range(0, n - size + 1, size):
            yield start, height


def matching_positions(records, start, height):
    answer = {}
    for position in range(start, start + (1 << height)):
        answer.setdefault(records[position].key, []).append(position)
    return answer


class GroupArchiveTests(unittest.TestCase):
    def assert_budget(self, archive):
        n = len(archive.records)
        cover_roots = sum(len(block.roots) for block in archive.cover.values())
        distinct = len({record.key for record in archive.records})
        self.assertEqual(len(archive.groups), 2 * n - cover_roots)
        self.assertLessEqual(len(archive.groups), 2 * n - distinct)
        self.assertEqual(len(archive.identities), len(archive.groups))
        self.assertEqual(len(archive.masks), n)
        self.assertLessEqual(cover_roots, n)
        self.assertLessEqual(archive.mask_updates, n * max(0, n.bit_length() - 1))
        self.assertEqual(archive.references_hashed, n + archive.mask_updates)

    def assert_all_groups(self, archive):
        for start, height in closed_intervals(len(archive.records)):
            for positions in matching_positions(archive.records, start, height).values():
                expected = reference_value(archive.records, positions)
                first_id = None
                for position in positions:
                    group_id = archive.resolve(position, height)
                    if first_id is None:
                        first_id = group_id
                    self.assertEqual(group_id, first_id)
                    self.assertEqual(archive.groups[group_id].value, expected)
                    self.assertEqual(list(archive.positions(group_id)), positions)
                    COUNTS["selections"] += 1

    def test_exhaustive_small_streams(self):
        for size in range(8):
            for keys in itertools.product(range(3), repeat=size):
                archive = GroupArchive()
                for position, key in enumerate(keys):
                    archive.append(Record(key, f"value-{position}".encode()))
                    self.assert_budget(archive)
                self.assert_all_groups(archive)
                COUNTS["streams"] += 1

    def test_tight_counts_and_adversarial_distributions(self):
        n = 512
        rng = random.Random(20260923)
        profiles = [list(range(n)), [0] * n, [i % 7 for i in range(n)],
                    [int(f"{i:09b}"[::-1], 2) % 23 for i in range(n)],
                    [rng.randrange(32) for _ in range(n)]]
        for keys in profiles:
            archive = GroupArchive()
            for position, key in enumerate(keys):
                archive.append(Record(key, position.to_bytes(8, "big")))
                self.assert_budget(archive)
            self.assert_all_groups(archive)
            self.assertEqual(len(archive.groups), 2 * n - len(set(keys)))
            if len(set(keys)) == n:
                self.assertEqual(archive.mask_updates, 0)
            if len(set(keys)) == 1:
                self.assertEqual(archive.mask_updates, n * 9)
                self.assertEqual(archive.references_hashed, n * 10)
            COUNTS["streams"] += 1

    def test_historical_roots_after_future_merges(self):
        rng = random.Random(71)
        for _ in range(24):
            archive = GroupArchive()
            frozen = {}
            for position in range(65):
                archive.append(Record(2 * rng.randrange(9), bytes([position])))
                n = position + 1
                height = 0
                while n % (1 << height) == 0:
                    start = n - (1 << height)
                    groups = matching_positions(archive.records, start, height)
                    entries = [(key, reference_value(archive.records, positions))
                               for key, positions in sorted(groups.items())]
                    frozen[start, height] = Catalog.build(entries).digest
                    height += 1
            for (start, height), old_root in frozen.items():
                groups = matching_positions(archive.records, start, height)
                entries = [(key, archive.groups[archive.resolve(positions[0], height)].value)
                           for key, positions in sorted(groups.items())]
                recovered = Catalog.build(entries)
                self.assertEqual(recovered.digest, old_root)
                COUNTS["historical_roots"] += 1
                for key in range(20):
                    expected = (reference_value(archive.records, groups[key])
                                if key in groups else None)
                    self.assertTrue(verify(old_root, key, expected, recovered.prove(key)))
                    COUNTS["native_proofs"] += 1

    def test_word_boundary_masks(self):
        position = (1 << 65) + 123
        mask = (1 << 64) | (1 << 63) | (1 << 3)
        for height, branch in [(0, 0), (2, 0), (3, 3), (62, 3),
                               (63, 63), (64, 64), (65, 64)]:
            self.assertEqual(branch_address(position, height, mask),
                             ((position >> branch) << branch, branch))
        self.assertEqual(branch_address(position, 100, 0), (position, 0))
        with self.assertRaises(ValueError):
            branch_address(position, -1, mask)

    def test_unfinished_interval_is_not_queryable(self):
        archive = GroupArchive()
        for key in [4, 1, 4]:
            archive.append(Record(key, b"record"))
        with self.assertRaises(ValueError):
            archive.resolve(0, 2)
        with self.assertRaises(ValueError):
            archive.resolve(2, 1)
        with self.assertRaises(ValueError):
            archive.resolve(3, 0)


class NativeProofTests(unittest.TestCase):
    def test_bit_reversal_materialized_hash_count(self):
        for height in range(1, 9):
            n = 1 << height
            records = [Record(int(f"{i:0{height}b}"[::-1], 2), b"v")
                       for i in range(n)]
            leaves = [(record.key, reference_value(records, [i]))
                      for i, record in enumerate(records)]
            for shape in ["median", "comb", "quarter"]:
                hashes = set()

                def build(entries):
                    if len(entries) == 1:
                        tree = Catalog.build(entries)
                    else:
                        split = (len(entries) // 2 if shape == "median" else
                                 1 if shape == "comb" else max(1, len(entries) // 4))
                        left, right = build(entries[:split]), build(entries[split:])
                        separator = entries[split][0]
                        tree = Catalog(internal_hash(separator, left.digest, right.digest),
                                       separator=separator, left=left, right=right)
                    hashes.add(tree.digest)
                    return tree

                for start, interval_height in closed_intervals(n):
                    build(sorted(leaves[start:start + (1 << interval_height)]))
                self.assertEqual(len(hashes), n * height + 1)
                COUNTS["materialized_forest_cases"] += 1

    def test_whole_list_monitor_rejects_extra_and_missing_values(self):
        records = [Record(7, b"fabricated first"), Record(7, b"owner first"),
                   Record(2, b"unrelated"), Record(7, b"owner second")]
        owner = reference_value(records, [1, 3])
        for corrupted_positions in [[0, 1, 3], [1], [3]]:
            corrupted = reference_value(records, corrupted_positions)
            catalog = Catalog.build([(7, corrupted)])
            proof = catalog.prove(7)
            self.assertTrue(verify(catalog.digest, 7, corrupted, proof))
            self.assertFalse(verify(catalog.digest, 7, owner, proof))

    def test_native_paths_bind_separators_and_entire_tuple(self):
        records = [Record(key, b"v") for key in [2, 4, 6]]
        entries = [(record.key, reference_value(records, [i]))
                   for i, record in enumerate(records)]
        catalog = Catalog.build(entries)
        proof = catalog.prove(2)
        value = entries[0][1]
        self.assertTrue(verify(catalog.digest, 2, value, proof))
        self.assertFalse(verify(catalog.digest, 2, None, proof))
        mutations = [replace(value, count=2), replace(value, last=9),
                     replace(value, first_digest=b"\x00" * 32),
                     replace(value, digest=b"\x00" * 32)]
        for changed in mutations:
            tampered = Proof((2, changed), proof.path)
            self.assertFalse(verify(catalog.digest, 2, changed, tampered))
        separator, sibling = proof.path[0]
        for altered in [(separator + 1, sibling), (separator, b"\x00" * 32),
                        (separator, b"short")]:
            tampered = Proof(proof.terminal, (altered,) + proof.path[1:])
            self.assertFalse(verify(catalog.digest, 2, value, tampered))
        for key in [0, 1, 3, 5, 7]:
            self.assertTrue(verify(catalog.digest, key, None, catalog.prove(key)))
        empty = Catalog.build([])
        self.assertTrue(verify(empty.digest, 2, None, empty.prove(2)))
        with self.assertRaises(ValueError):
            Catalog.build([entries[0], entries[0]])

    def test_value_encoding_rejects_variable_width_digest_fields(self):
        value = reference_value([Record(1, b"v")], [0])
        for field in ["digest", "first_digest", "last_digest"]:
            for width in [0, 31, 33, 64]:
                with self.assertRaises(ValueError):
                    replace(value, **{field: bytes(width)})


if __name__ == "__main__":
    unittest.main()
