"""Exact correctness/cost diagnostics; no latency or implementation-size claim."""
import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from itertools import combinations, permutations
import json
from pathlib import Path
import platform
import unittest

from model import (
    Archive, EliasFano, Exclusion, HistoricalFolds, Inverse, Interval, Leaf,
    LeafExclusion, Opaque, Query, Run, Visit, anchor_interval, branch_root,
    checkpoint, cover, digest, empty_chain, ready_range,
    exclusion_intervals, key, merge_runs, next_chain,
    source_root, value, verify_gap_history, verify_gap_latest, verify_history, verify_latest,
)


CONTEXT = bytes(range(32))
COUNTS = Counter()
ROWS = []


def make(sequence, context=CONTEXT):
    archive = Archive(context)
    for position, label in enumerate(sequence):
        archive.append(key(label), value(position))
    return archive


def partitions(length):
    def visit(prefix, largest):
        if len(prefix) == length:
            yield tuple(prefix)
        else:
            for label in range(largest + 2):
                yield from visit(prefix + [label], max(largest, label))
    yield from visit([], -1)


def literal_cover(count):
    stack = []
    for position in range(count):
        stack.append((position, 1))
        while len(stack) > 1:
            (a, mass), (b, other) = stack[-2:]
            if mass != other or b != a + mass or a % (2 * mass) or a + 4 * mass > count:
                break
            stack[-2:] = [(a, 2 * mass)]
    return tuple(Interval(start, mass.bit_length() - 1) for start, mass in stack)


def classify(part):
    if isinstance(part, Visit):
        classify(part.left)
        classify(part.right)
    elif isinstance(part, Exclusion):
        COUNTS["occupied_exclusions" if part.occupant else "zero_exclusions"] += 1
    elif isinstance(part, LeafExclusion):
        COUNTS["leaf_exclusions"] += 1


def mutate_first(proof, predicate, transform):
    found = False

    def visit(part):
        nonlocal found
        if not found and predicate(part):
            found = True
            return transform(part)
        if isinstance(part, Visit):
            return replace(part, left=visit(part.left), right=visit(part.right))
        return part
    changed = replace(proof, parts=tuple(visit(part) for part in proof.parts))
    assert found
    return changed


def proof_units(proof):
    """Hash/address/payload objects, NOT a serialization or byte measurement."""
    def part_units(part):
        if isinstance(part, Opaque):
            return 1
        if isinstance(part, Leaf):
            return 5
        if isinstance(part, LeafExclusion):
            return 5
        if isinstance(part, Visit):
            return 3 + part_units(part.left) + part_units(part.right)
        if isinstance(part, Exclusion):
            cells = sum(2 + len(p.siblings) for p in part.query + part.owner)
            source = 5 + 4 * len(part.occupant.steps) if part.occupant else 0
            return 5 + cells + source
        raise AssertionError("unknown proof shape")
    return 3 + sum(part_units(part) for part in proof.parts)


class Checks(unittest.TestCase):
    def rejected(self, call):
        with self.assertRaises(ValueError):
            call()
        COUNTS["rejected_mutations"] += 1

    def check_archive(self, sequence, exhaustive=True):
        archive = make(sequence)
        prefixes = range(len(sequence) + 1) if exhaustive else sorted({0, 1, 2, 3, len(sequence) // 2, len(sequence) - 1, len(sequence)})
        labels = sorted(set(sequence) | {max(sequence, default=-1) + 1})
        for count in prefixes:
            cp = archive.checkpoint(count)
            self.assertEqual(archive.folds.roots[count], cp)
            for label in labels:
                expected = tuple((i, value(i)) for i in range(count) if sequence[i] == label)
                proof = archive.query(count, key(label))
                result = verify_latest(CONTEXT, cp, count, key(label), proof)
                self.assertEqual(result.position if result else None, expected[-1][0] if expected else None)
                self.assertEqual(result.count if result else 0, len(expected))
                self.assertEqual(verify_history(CONTEXT, cp, count, key(label), proof, expected), result)
                gap_proof = archive.gap_query(count, key(label))
                self.assertEqual(verify_gap_latest(CONTEXT, cp, count, key(label), gap_proof), result)
                self.assertEqual(verify_gap_history(CONTEXT, cp, count, key(label), gap_proof, expected), result)
                gap = count - expected[-1][0] - 1 if expected else count
                self.assertLessEqual(proof_units(gap_proof), 200 * (1 + gap.bit_length()) ** 2)
                if expected and gap == 0:
                    self.assertEqual(proof_units(gap_proof), 8)
                COUNTS["gap_latest_checks"] += 1
                COUNTS["gap_history_checks"] += 1
                for part in proof.parts:
                    classify(part)
                COUNTS["latest_checks"] += 1
                COUNTS["history_checks"] += 1
                for start in {0, count // 2, count}:
                    actual = result is None or result.position < start
                    self.assertEqual(actual, not any(sequence[i] == label for i in range(start, count)))
                    COUNTS["suffix_checks"] += 1
        for interval, node in archive.nodes.items():
            for position in range(interval.start, interval.end):
                self.assertEqual(source_root(CONTEXT, interval, node.source(position)), node.root)
                COUNTS["source_checks"] += 1
            representatives = {}
            for position in range(interval.start, interval.end):
                representatives.setdefault(key(sequence[position]), position)
            self.assertEqual(dict(node.run.entries), representatives)
            self.assertEqual([node.run.entries[i][1] for i in node.run.chronology], sorted(representatives.values()))
            if interval.height:
                self.assertEqual(node.merge_reads, len(node.left.run.entries) + len(node.right.run.entries))
                self.assertEqual(node.inverse.build_calls, len(representatives))
                self.assertLessEqual(node.inverse.bits, 3 * len(representatives))
                self.assertLess(node.representatives.high_length, 3 * len(representatives))
                for rank, position in enumerate(sorted(representatives.values())):
                    self.assertEqual(node.representatives.select(rank), position - interval.start)
                for rank in range(len(representatives)):
                    inverse, calls = node.inverse.invert(rank, node.permutation)
                    self.assertEqual(node.permutation(inverse), rank)
                    self.assertLessEqual(calls, min(interval.height, len(representatives)))
                    COUNTS["occupant_inverse_checks"] += 1
            COUNTS["run_checks"] += 1
        COUNTS["source_sequences"] += 1
        return archive

    def test_original_prefix_queries_all_small_equality_patterns(self):
        for length in range(8):
            for sequence in partitions(length):
                self.check_archive(sequence)

    def test_larger_patterns_and_counted_payloads(self):
        fixtures = {
            "fresh": tuple(range(257)),
            "hot": (0,) * 257,
            "cycle11": tuple(i % 11 for i in range(257)),
            "runs": tuple(i // 17 for i in range(257)),
            "hot_singletons": tuple(i + 1 if i % 16 == 0 else 0 for i in range(257)),
            "zigzag": tuple((i * 47) % 31 for i in range(257)),
        }
        for name, sequence in fixtures.items():
            archive = self.check_archive(sequence, exhaustive=False)
            nodes = [node for interval, node in archive.nodes.items() if interval.height]
            rows = {
                "fixture": name, "events": len(sequence), "distinct": len(set(sequence)),
                "interval_distinct_total": sum(len(node.run.entries) for node in archive.nodes.values()),
                "set_cell_bits": sum(2 * len(node.table.cells) for node in nodes),
                "representative_ef_bits": sum(node.representatives.bits for node in nodes),
                "inverse_payload_bits": sum(node.inverse.bits for node in nodes),
                "graph_trials": sum(node.table.trials for node in nodes),
                "merge_child_reads": sum(node.merge_reads for node in nodes),
            }
            counts = Counter(sequence)
            a = sum(f * ((len(sequence) - 1) // f).bit_length() for f in counts.values())
            self.assertLessEqual(rows["interval_distinct_total"], a + 2 * len(sequence))
            # A coarse rational-only bound for R: 4L*ceil(log D)+8L.
            self.assertLessEqual(rows["representative_ef_bits"], len(sequence) * (4 * (len(counts) - 1).bit_length() + 8))
            ROWS.append(rows)

    def test_future_appends_preserve_original_roots_and_queries(self):
        archive = make(tuple(i % 5 for i in range(25)))
        saved = {(count, label): (archive.checkpoint(count), archive.query(count, key(label)))
                 for count in range(26) for label in range(7)}
        saved_gap = {(count, label): archive.gap_query(count, key(label)) for count, label in saved}
        for position in range(25, 97):
            archive.append(key(position % 9), value(position))
        for (count, label), (root, proof) in saved.items():
            self.assertEqual(archive.checkpoint(count), root)
            self.assertEqual(archive.query(count, key(label)), proof)
            verify_latest(CONTEXT, root, count, key(label), proof)
            self.assertEqual(archive.gap_query(count, key(label)), saved_gap[count, label])
            verify_gap_latest(CONTEXT, root, count, key(label), saved_gap[count, label])
            COUNTS["preserved_old_proofs"] += 1
            COUNTS["preserved_old_gap_proofs"] += 1

    def test_gap_geometry_against_leaf_reduction(self):
        for count in range(513):
            self.assertEqual(cover(count), literal_cover(count))
            self.assertLessEqual(max(Counter(i.height for i in cover(count)).values(), default=0), 3)
            for anchor in [None, *range(count)]:
                intervals = exclusion_intervals(count, anchor)
                start = 0 if anchor is None else anchor + 1
                at = start
                levels = Counter()
                for interval in intervals:
                    self.assertEqual(interval.start, at)
                    at = interval.end
                    levels[interval.height] += 1
                self.assertEqual(at, count)
                self.assertLessEqual(max(levels.values(), default=0), 4)
                gap = count - start
                if gap:
                    self.assertLessEqual(sum(1 + i.height for i in intervals), 2 * gap.bit_length() * (gap.bit_length() + 1))
                else:
                    self.assertFalse(intervals)
                COUNTS["gap_partitions"] += 1
        for height in range(4, 64):
            for count in [(1 << height) - 1, 1 << height, (1 << height) + 1]:
                for gap in [0, 1, 2, height, count // 2, count - 1, count]:
                    anchor = count - gap - 1 if gap < count else None
                    pieces = exclusion_intervals(count, anchor)
                    self.assertEqual(sum(i.mass for i in pieces), gap)
                    self.assertLessEqual(max(Counter(i.height for i in pieces).values(), default=0), 4)
                    if anchor is not None:
                        containing = next(i for i in cover(count) if i.start <= anchor < i.end)
                        self.assertEqual(anchor_interval(count, anchor), containing)
                        self.assertLessEqual(containing.mass, max(1, gap))
                        suffix = tuple(i for i in cover(count) if i.start >= containing.start)
                        self.assertEqual(ready_range(containing.start, count), suffix)
                    COUNTS["large_integer_gap_partitions"] += 1

    def test_persistent_folds_have_linear_records_and_repair_only_the_suffix(self):
        folds = HistoricalFolds(CONTEXT)
        def root(interval):
            return digest(b"fold-fixture", interval.frame())
        saved = []
        for count in range(1, 4098):
            before, removed, inspected = len(folds.records), folds.removed, folds.inspected
            published = folds.advance(count, root)
            intervals = cover(count)
            self.assertEqual(published, checkpoint(CONTEXT, count, [root(i) for i in intervals]))
            self.assertEqual(tuple(folds.records[i].interval for i in folds.active), intervals)
            new = len(folds.records) - before
            valuation = (count & -count).bit_length() - 1
            self.assertLessEqual(new, 3 * (valuation + 1))
            self.assertLessEqual(folds.inspected - inspected, folds.removed - removed + 1)
            self.assertLessEqual(folds.removed, len(folds.records))
            self.assertLessEqual(len(folds.records), 3 * (2 * count - count.bit_count()))
            self.assertEqual(len(folds.tails), count + 1)
            if count < 128 or count in {255, 256, 257, 1023, 1024, 1025, 4097}:
                for anchor in [0, count // 2, count - 1]:
                    containing = anchor_interval(count, anchor)
                    prefix, suffix = folds.suffix(count, containing.start)
                    self.assertEqual(tuple(r.interval for r in suffix), tuple(i for i in intervals if i.start >= containing.start))
                    folded = digest(b"empty", CONTEXT)
                    for interval in intervals:
                        if interval == containing:
                            break
                        folded = digest(b"fold", CONTEXT, interval.frame(), folded, root(interval))
                    self.assertEqual(prefix, folded)
                    gap = count - anchor - 1
                    self.assertLessEqual(len(suffix), 3 * (1 + gap.bit_length()))
                    saved.append((count, containing.start, prefix, suffix))
                    COUNTS["historical_fold_suffixes"] += 1
            COUNTS["incremental_fold_checkpoints"] += 1
        for count, start, prefix, suffix in saved:
            self.assertEqual(folds.suffix(count, start), (prefix, suffix))
        ROWS.append({"fixture": "persistent_fold_records", "events": 4097,
                     "records": len(folds.records), "removed_active_entries": folds.removed,
                     "inspected_active_entries": folds.inspected,
                     "scope": "counted immutable records; Python memory and elapsed time excluded"})
        self.rejected(lambda: folds.suffix(4098, 0))
        self.rejected(lambda: folds.suffix(4097, 1))
        self.rejected(lambda: folds.advance(5000, root))
        broken = HistoricalFolds(CONTEXT)
        def unavailable(_):
            raise ValueError("missing interval root")
        self.rejected(lambda: broken.advance(1, unavailable))
        self.rejected(lambda: broken.advance(1, root))

    def test_gap_proof_rejects_bad_prefix_cuts_and_endpoint_splicing(self):
        archive = make(tuple(i % 5 for i in range(97)))
        cp, label = archive.checkpoint(65), key(4)
        proof = archive.gap_query(65, label)
        self.assertEqual(proof.position, 64)
        self.assertEqual(proof_units(proof), 8)
        wrongs = [replace(proof, prefix=bytes(32)), replace(proof, prefix=proof.prefix[:-1]),
                  replace(proof, parts=()), replace(proof, count=64),
                  replace(proof, position=63), replace(proof, position=None),
                  replace(proof, parts=proof.parts + proof.parts)]
        for wrong in wrongs:
            self.rejected(lambda: verify_gap_latest(CONTEXT, cp, 65, label, wrong))
        self.rejected(lambda: verify_gap_latest(bytes([3]) * 32, cp, 65, label, proof))
        self.rejected(lambda: verify_gap_latest(CONTEXT, cp, 65, key(3), proof))
        self.rejected(lambda: verify_gap_latest(CONTEXT, archive.checkpoint(66), 65, label, proof))
        old = archive.gap_query(64, key(3))
        self.rejected(lambda: verify_gap_latest(CONTEXT, cp, 65, label, replace(proof, prefix=old.prefix)))
        absent = archive.gap_query(65, key(99))
        self.rejected(lambda: verify_gap_latest(CONTEXT, cp, 65, key(99), replace(absent, prefix=proof.prefix)))
        self.rejected(lambda: verify_gap_latest(CONTEXT, cp, 65, key(99), replace(absent, parts=absent.parts[1:])))
        empty = archive.gap_query(0, key(99))
        self.rejected(lambda: verify_gap_latest(CONTEXT, archive.checkpoint(0), 0, key(99), replace(empty, prefix=proof.prefix)))
        occurrences = tuple((i, value(i)) for i in range(65) if i % 5 == 4)
        self.rejected(lambda: verify_gap_history(CONTEXT, cp, 65, label, proof, occurrences[1:]))

    def test_ef_all_small_subsets_and_linear_merge(self):
        for universe in range(1, 14):
            for count in range(1, universe + 1):
                for positions in combinations(range(universe), count):
                    encoded = EliasFano(universe, list(positions))
                    self.assertEqual([encoded.select(i) for i in range(count)], list(positions))
                    self.assertLessEqual(encoded.bits, count * (encoded.low_width + 3))
                    self.assertLess(encoded.high_length, 3 * count)
                    COUNTS["ef_subsets"] += 1
        for a in range(16):
            for b in range(16):
                left_keys = [key(i) for i in range(4) if a >> i & 1]
                right_keys = [key(i) for i in range(4) if b >> i & 1]
                left_positions = {k: i for i, k in enumerate(reversed(left_keys))}
                right_positions = {k: 4 + i for i, k in enumerate(reversed(right_keys))}
                def run(items):
                    entries = tuple(sorted(items.items()))
                    return Run(entries, tuple(sorted(range(len(entries)), key=lambda i: entries[i][1])))
                merged, reads = merge_runs(run(left_positions), run(right_positions))
                expected = right_positions | left_positions
                self.assertEqual(dict(merged.entries), expected)
                self.assertEqual([merged.entries[i][1] for i in merged.chronology], sorted(expected.values()))
                self.assertEqual(reads, len(left_positions) + len(right_positions))
                COUNTS["independent_merges"] += 1

    def test_systematic_inverse_against_every_small_permutation(self):
        for length in range(1, 8):
            for permutation in permutations(range(length)):
                for stride in {1, 2, length.bit_length(), length + 1}:
                    index = Inverse(length, stride, permutation.__getitem__)
                    self.assertEqual(index.build_calls, length)
                    for target in range(length):
                        inverse, calls = index.invert(target, permutation.__getitem__)
                        self.assertEqual(permutation[inverse], target)
                        self.assertLessEqual(calls, min(stride, length))
                        COUNTS["inverse_permutation_queries"] += 1

    def test_representative_bits_are_not_entropy_only(self):
        # Symbolic counts for N=2^K, K=2^j: one new key every K events,
        # all other events share key zero. These are arithmetic identities,
        # not allocated source arrays or native 64-bit execution claims.
        for j in range(2, 9):
            height = 1 << j
            length = 1 << height
            rare = length // height
            phi, ef = length, 0
            for h in range(1, height + 1):
                mass, intervals = 1 << h, length >> h
                if h < j:
                    types = [(1, intervals - rare), (2, rare)]
                else:
                    types = [(mass // height + 1, intervals)]
                for distinct, multiplicity in types:
                    b = (mass // distinct).bit_length() - 1
                    phi += multiplicity * distinct
                    ef += multiplicity * (distinct * b + ((mass - 1) >> b) + distinct)
            self.assertLessEqual(phi, 3 * length)
            self.assertGreaterEqual(ef, rare * (height - j + 1) * (j - 1))
            ROWS.append({"fixture": "symbolic_hot_singletons", "log2_events": height,
                         "interval_distinct_total": str(phi), "representative_ef_bits": str(ef),
                         "ef_to_phi_ratio": ef / phi,
                         "scope": "exact integer counts; not an allocated model or native profile"})
            COUNTS["entropy_counterexample_sizes"] += 1

    def test_proof_mutations_and_history_omissions(self):
        archive = make(tuple(i % 7 for i in range(65)))
        count, label = 65, key(2)
        cp, proof = archive.checkpoint(count), archive.query(count, label)
        occurrences = tuple((i, value(i)) for i in range(count) if i % 7 == 2)
        for wrong in [occurrences[1:], occurrences[:-1], occurrences + occurrences[-1:], tuple(reversed(occurrences)),
                      occurrences[:2] + ((occurrences[2][0], value(999)),) + occurrences[3:],
                      occurrences[:2] + ((occurrences[2][0] + 1, occurrences[2][1]),) + occurrences[3:]]:
            self.rejected(lambda: verify_history(CONTEXT, cp, count, label, proof, wrong))
        for wrong in [replace(proof, count=count - 1), replace(proof, position=-1),
                      replace(proof, position=count), replace(proof, parts=proof.parts[:-1]),
                      replace(proof, parts=proof.parts + proof.parts[:1]), replace(proof, position=proof.position - 7)]:
            self.rejected(lambda: verify_latest(CONTEXT, cp, count, label, wrong))
        self.rejected(lambda: verify_latest(bytes([255]) * 32, cp, count, label, proof))
        self.rejected(lambda: verify_latest(CONTEXT, cp, count, key(3), proof))
        self.rejected(lambda: verify_latest(CONTEXT, archive.checkpoint(64), count, label, proof))
        occupied = lambda part: isinstance(part, Exclusion) and part.occupant is not None
        # Obtain an absence proof containing an occupied vertex with a genuine owner.
        for candidate in range(8, 512):
            absent = archive.query(count, key(candidate))
            try:
                mutate_first(absent, occupied, lambda part: part)
                break
            except AssertionError:
                continue
        else:
            self.fail("missing collision fixture")
        transforms = [
            lambda p: replace(p, occupant=None),
            lambda p: replace(p, owner=()),
            lambda p: replace(p, descriptor=replace(p.descriptor, nonce=p.descriptor.nonce + 1)),
            lambda p: replace(p, descriptor=replace(p.descriptor, distinct=0)),
            lambda p: replace(p, occupant=replace(p.occupant, steps=p.occupant.steps[:-1])),
            lambda p: replace(p, occupant=replace(p.occupant, leaf=replace(p.occupant.leaf, position=count))),
            lambda p: replace(p, occupant=replace(p.occupant, leaf=replace(p.occupant.leaf, label=key(candidate)))),
            lambda p: replace(p, left=bytes(32)),
            lambda p: replace(p, query=(replace(p.query[0], block=p.query[0].block + 1), p.query[1])),
            lambda p: replace(p, query=(replace(p.query[0], data=bytes([p.query[0].data[0] ^ 1]) + p.query[0].data[1:]), p.query[1])),
            lambda p: replace(p, query=(replace(p.query[0], siblings=p.query[0].siblings + (bytes(32),)), p.query[1])),
        ]
        for transform in transforms:
            wrong = mutate_first(absent, occupied, transform)
            self.rejected(lambda: verify_latest(CONTEXT, cp, count, key(candidate), wrong))
        # A real, same-context source owner from another source is not enough.
        foreign = make(tuple((i + 3) % 7 for i in range(65)))
        def wrong_owner(part):
            height = len(part.occupant.steps)
            position = part.occupant.leaf.position
            interval = Interval(position - position % (1 << height), height)
            return replace(part, occupant=foreign.nodes[interval].source(position))
        wrong = mutate_first(absent, occupied, wrong_owner)
        self.rejected(lambda: verify_latest(CONTEXT, cp, count, key(candidate), wrong))

    def test_explicit_semantic_replay_boundaries(self):
        archive = make(tuple(range(16)))
        genuine = archive.checkpoint(16)
        node = archive.nodes[Interval(0, 3)]
        target = key(0)
        vertex = node.table.forward(target)
        node.table.cells[vertex] &= 1  # Preserve orientation, falsify occupancy.
        node.table.rehash()
        node.root = branch_root(CONTEXT, node.interval, node.table.descriptor, node.left.root, node.right.root)
        false_cp = archive.checkpoint(16)
        self.assertNotEqual(false_cp, genuine)
        false_absence = Query(16, None, tuple(archive.nodes[i].exclude(target) for i in cover(16)))
        self.assertIsNone(verify_history(CONTEXT, false_cp, 16, target, false_absence, ()))
        positive = archive.query(16, target)
        self.assertEqual(verify_latest(CONTEXT, false_cp, 16, target, positive).position, 0)
        self.assertEqual(make(tuple(range(16))).checkpoint(16), genuine)
        self.rejected(lambda: verify_latest(CONTEXT, genuine, 16, target, false_absence))
        COUNTS["false_set_root_accepts_conflicting_answers"] += 1

        chain_archive = make((0, 1, 0))
        original_cp = chain_archive.checkpoint(3)
        old = chain_archive.leaves[2]
        forged = replace(old, count=1, head=next_chain(CONTEXT, old.label, 1, empty_chain(CONTEXT, old.label), 2, old.record))
        chain_archive.leaves[2] = forged
        chain_archive.nodes[Interval(2, 0)].leaf = forged
        chain_archive.nodes[Interval(2, 0)].root = forged.root(CONTEXT)
        false_cp = chain_archive.checkpoint(3)
        self.assertNotEqual(false_cp, original_cp)
        proof = chain_archive.query(3, key(0))
        self.assertEqual(verify_history(CONTEXT, false_cp, 3, key(0), proof, ((2, value(2)),)), forged)
        self.rejected(lambda: verify_history(CONTEXT, original_cp, 3, key(0), proof, ((2, value(2)),)))
        COUNTS["false_chain_root_accepts_truncated_history"] += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    paths = [Path(__file__).resolve(), Path(__file__).resolve().with_name("model.py")]
    before = {str(path.relative_to(Path.cwd())): sha256(path.read_bytes()).hexdigest() for path in paths}
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    after = {str(path.relative_to(Path.cwd())): sha256(path.read_bytes()).hexdigest() for path in paths}
    if before != after:
        raise RuntimeError("sources changed during diagnostic")
    evidence = {
        "scope": "detached digest-event relation and finite cost identities; no efficient archive, raw certification, full wire, security parameter, or timing claim",
        "python": platform.python_version(), "source_sha256": before,
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "checks": dict(sorted(COUNTS.items())), "payload_rows": ROWS,
    }
    args.evidence.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    if not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    main()
