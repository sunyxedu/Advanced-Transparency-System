"""Independent exhaustive geometry checks for fractional catalog publication."""

import unittest

from delayed import (Interval, build_window, canonical_range, extension_plan,
                     pending_prefix, ready_cover, ready_range)


COUNTS = {}


def all_completed(count):
    return tuple(Interval(start, height)
                 for height in range(count.bit_length())
                 for start in range(0, count - (1 << height) + 1, 1 << height))


def brute_ready_range(left, right, count, base_height):
    nodes = {node for node in all_completed(right)
             if node.start >= left and node.ready_at(base_height) <= count}
    return tuple(sorted(node for node in nodes if node.parent() not in nodes))


class DelayedGeometryTests(unittest.TestCase):
    def test_ready_and_pending_against_all_completed_nodes(self):
        cases = 0
        for base in range(6):
            for count in range(513):
                nodes = all_completed(count)
                ready = ready_cover(count, base)
                pending = pending_prefix(count, base)
                self.assertEqual(ready, brute_ready_range(0, count, count, base))
                self.assertEqual(set(pending), {node for node in nodes if node.ready_at(base) > count})
                self.assertEqual(len(ready), count.bit_count() + len(pending))
                self.assertEqual(sum(block.size for block in ready), count)
                self.assertLessEqual(len(pending), max(0, count.bit_length() - 1 - base))
                if base == 0 and count:
                    self.assertEqual(len(ready), count.bit_count() + count.bit_length() - 1)
                cases += 1
        COUNTS["all_node_cover_cases"] = cases

    def test_every_later_old_root_has_a_negative_check(self):
        pairs, old_roots = 0, 0
        for base in range(6):
            covers = [ready_cover(n, base) for n in range(257)]
            obligations = [set(covers[p]) | set(pending_prefix(p, base)) for p in range(257)]
            for count in range(257):
                for first in range(count + 1):
                    for root in covers[count]:
                        if root.end <= first:
                            self.assertIn(root, obligations[first])
                            old_roots += 1
                    pairs += 1
        COUNTS["registration_checkpoint_pairs"] = pairs
        COUNTS["later_old_roots_checked"] = old_roots

    def test_delayed_root_missing_from_initial_absence_proof(self):
        first, initial_count, later_count = 5, 6, 8
        missed = Interval(0, 2)
        initial_prefix = ready_range(0, first, initial_count, 0)
        self.assertEqual(initial_prefix, (Interval(0, 1), Interval(2, 1), Interval(4, 0)))
        self.assertNotIn(missed, initial_prefix)
        self.assertNotIn(missed, ready_cover(first, 0))
        self.assertIn(missed, ready_cover(later_count, 0))
        self.assertLessEqual(missed.end, first)
        self.assertIn(missed, pending_prefix(first, 0))
        # A previously ready pending interval must also be checked at registration.
        self.assertIn(Interval(2, 1), pending_prefix(first, 0))
        self.assertEqual(Interval(2, 1).ready_at(0), initial_count)

    def test_extension_partitions_and_exact_merge_count(self):
        pairs, merges = 0, 0
        for base in range(6):
            for count in range(129):
                for old in range(count + 1):
                    plan = extension_plan(old, count, base)
                    self.assertEqual(plan.suffix, brute_ready_range(old, count, count, base))
                    self.assertEqual(plan.new, brute_ready_range(0, count, count, base))
                    self.assertEqual(len(plan.merges), len(plan.old) + len(plan.suffix) - len(plan.new))
                    self.assertLessEqual(len(plan.suffix), len(canonical_range(old, count))
                                         + len(pending_prefix(count, base)))
                    available = set(plan.old + plan.suffix)
                    for parent in plan.merges:
                        for child in parent.children():
                            self.assertIn(child, available)
                            available.remove(child)
                        self.assertNotIn(parent, available)
                        available.add(parent)
                    self.assertEqual(available, set(plan.new))
                    pairs += 1
                    merges += len(plan.merges)
        COUNTS["extension_pairs"] = pairs
        COUNTS["chronology_merges"] = merges

    def test_build_dependencies_and_service_windows(self):
        jobs = 0
        for height in range(1, 62):
            for base in range(height + 1):
                for ordinal in (0, 1, 2, 7, 63):
                    block = Interval(ordinal << height, height)
                    window = build_window(block, base)
                    if height <= base:
                        self.assertIsNone(window)
                        continue
                    self.assertEqual(window.ticks * window.quota, block.size)
                    self.assertEqual(window.deadline, block.ready_at(base))
                    self.assertLessEqual(max(c.ready_at(base) for c in block.children()), window.start)
                    following = build_window(Interval(block.end, height), base)
                    self.assertLessEqual(window.cleanup_deadline, following.start)
                    self.assertLessEqual(window.deadline, 2 * block.end)
                    jobs += 1
        COUNTS["linear_job_windows"] = jobs

    def test_per_tick_build_cleanup_and_resident_job_bounds(self):
        ticks = 0
        for base in range(5):
            nodes = all_completed(512)
            scheduled = [(node, build_window(node, base)) for node in nodes if node.height > base]
            for count in range(513):
                servicing, resident = {}, {}
                for node, window in scheduled:
                    if window.start < count <= window.cleanup_deadline:
                        servicing[node.height] = servicing.get(node.height, 0) + 1
                    if node.end <= count <= window.cleanup_deadline:
                        resident[node.height] = resident.get(node.height, 0) + 1
                self.assertTrue(all(number <= 1 for number in servicing.values()))
                self.assertTrue(all(number <= 2 for number in resident.values()))
                self.assertLessEqual(sum((1 << h) * number for h, number in resident.items()),
                                     4 * max(1, count))
                ticks += 1
        COUNTS["scheduler_ticks"] = ticks

    def test_large_word_endpoints_and_finite_monitoring(self):
        cases = 0
        for exponent in range(1, 63):
            for count in ((1 << exponent) - 1, 1 << exponent, (1 << exponent) + 1):
                for base in (0, 1, 3, 5, exponent):
                    cover = ready_cover(count, base)
                    pending = pending_prefix(count, base)
                    self.assertEqual(len(cover), count.bit_count() + len(pending))
                    cursor = 0
                    for node in cover:
                        self.assertEqual(node.start, cursor)
                        self.assertLessEqual(node.ready_at(base), count)
                        self.assertGreater(node.parent().ready_at(base), count)
                        cursor = node.end
                    self.assertEqual(cursor, count)
                    for node in pending:
                        self.assertLessEqual(node.ready_at(base), count + (count >> base))
                    for later in (count, count + 1, 2 * count):
                        checked = set(cover + pending)
                        for node in ready_cover(later, base):
                            if node.end <= count:
                                self.assertIn(node, checked)
                        plan = extension_plan(count, later, base)
                        self.assertEqual(plan.new, ready_cover(later, base))
                    cases += 1
        COUNTS["large_endpoint_cases"] = cases

    def test_invalid_ranges_and_profiles_are_rejected(self):
        for args in ((-1, 0), (1, 1), (0, -1)):
            with self.assertRaises(ValueError):
                Interval(*args)
        for args in ((-1, 0), (0, -1)):
            with self.assertRaises(ValueError):
                ready_cover(*args)
            with self.assertRaises(ValueError):
                pending_prefix(*args)
        with self.assertRaises(ValueError):
            ready_range(0, 3, 2, 0)
        with self.assertRaises(ValueError):
            extension_plan(5, 4, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
