"""Exhaust fixed-width native suffix placement and reopen the priced signed-source files."""

import argparse
from contextlib import ExitStack
from dataclasses import asdict
from functools import lru_cache
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from check_rfc_cold_hash_archive import Shape, build_inputs
from ct_cold_disclosure import TreeHash
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion
from rfc_cold_hash_archive import Plan
from rfc_cold_hash_placement import ExactPlan, ExactReader, row_anchors, write_exact


def brute(n, level):
    groups = {inclusion_path(Shape(n), i) for i in range(n)}
    groups.update(consistency_path(Shape(n), i) for i in range(n + 1))
    terminal = n.bit_count() - 1
    result = {}
    for mask in range(1 << max(0, terminal - 1)):
        depths = tuple(i for i in range(1, terminal) if mask & (1 << (i - 1)))

        @lru_cache(None)
        def price(start, width):
            if width & (width - 1) == 0:
                return 0 if width >= 1 << level else width - 1
            if n.bit_count() - width.bit_count() in depths:
                return 0
            split = split_size(width)
            return 1 + price(start, split) + price(start + split, width - split)

        worst = max(sum(price(a, w) for a, w in group) for group in groups)
        pair = len(depths), terminal - depths[0] if depths else 0
        result[worst] = min(result.get(worst, pair), pair)
    return result


def verify_planner():
    cases = 0
    for n in (*range(1, 97), 127, 145, 191, 255):
        for level in range(1, 7):
            exact = brute(n, level)
            for t in range(max(exact) + 2):
                expected = min((pair for worst, pair in exact.items() if worst <= t), default=None)
                actual = row_anchors(n, level, t)
                obtained = None if actual is None else (
                    len(actual), n.bit_count() - 1 - actual[0] if actual else 0)
                assert obtained == expected, (n, level, t, expected, actual)
                cases += 1
    return cases


def exercise(tree, leaves, budget, small):
    n = len(leaves)
    plan = min(ExactPlan.options(n, budget), key=lambda p: p.catalogue_bytes)
    uniform = Plan.choose(n, budget)
    checks = worst = index_reads = 0
    with TemporaryDirectory() as work:
        paths = [Path(work) / key for key in ('perfect', 'ragged', 'locator')]
        issued = []
        with ExitStack() as stack:
            handles = [stack.enter_context(p.open('xb')) for p in paths]
            carry, folds = write_exact(plan, leaves, *handles, lambda n, v: issued.append((n, v)),
                                       issued=lambda x: x == n)
        assert issued == [(n, tree.at(n).root)]
        final_anchors = row_anchors(n, plan.width.bit_length() - 1, budget)
        saved_folds = n.bit_count() - 1 - final_anchors[0] if final_anchors else 0
        assert folds == plan.unissued_folds + n.bit_count() - 1 - saved_folds
        assert sum(p.stat().st_size for p in paths) == plan.catalogue_bytes
        with ExitStack() as stack:
            handles = [stack.enter_context(p.open('rb')) for p in paths]
            reader = ExactReader(plan, leaves.__getitem__, *handles)
            rng = Random(21026)
            cuts = (range(1, n + 1) if small else sorted({n, *[2**i - 1 for i in range(1, n.bit_length())],
                                                         *[rng.randint(1, n) for _ in range(128)]}))
            for size in cuts:
                view = tree.at(size)
                positions = (range(size) if small else {0, size - 1, *[rng.randrange(size) for _ in range(5)]})
                prefix = (range(size + 1) if small else {0, size, size - 1, *[rng.randrange(size) for _ in range(5)]})
                for i in positions:
                    cut = reader.cut(size)
                    proof = cut.inclusion(i)
                    verify_inclusion(size, i, leaves[i], view.root, proof)
                    worst = max(worst, cut.fresh)
                    index_reads += cut.locator_reads
                    checks += 1
                for first in prefix:
                    cut = reader.cut(size)
                    proof = cut.consistency(first)
                    verify_consistency(first, size, tree.at(first).root, view.root, proof)
                    worst = max(worst, cut.fresh)
                    index_reads += cut.locator_reads
                    checks += 1
        assert worst <= budget
    return dict(plan=asdict(plan), exact_catalogue_bytes=plan.catalogue_bytes,
                uniform_catalogue_bytes=32 * (uniform.perfect_words + uniform.suffix_words),
                locator_reads=index_reads, worst_sampled_fresh=worst, verified=checks,
                final_only_carries=carry, final_only_suffix_joins=folds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path)
    parser.add_argument('--verifier', type=Path)
    parser.add_argument('--ct-log')
    args = parser.parse_args()
    if args.corpus:
        from source_public_sample import load
        sample = load(args.corpus.read_bytes(), args.verifier, args.ct_log)
        assert sample.base == 0
        leaves = [TreeHash.leaf(row) for row in sample.rows]
        return dict(signed_size=sample.signed_size, source_records=len(leaves),
                    root=sample.tree.at(len(leaves)).root.hex(),
                    runs=[exercise(sample.tree, leaves, t, False) for t in (8, 16, 64)])
    tree, leaves = build_inputs([i.to_bytes(2, 'big') for i in range(75)])
    return dict(checked_optima=verify_planner(), runs=[exercise(tree, leaves, t, True)
                for t in (0, 3, 8, 16, 40, 74)])


if __name__ == '__main__':
    print(json.dumps(main(), sort_keys=True))
