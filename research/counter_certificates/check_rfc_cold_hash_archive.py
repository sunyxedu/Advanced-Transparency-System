"""Verify packed historical RFC proofs, including every small native cache under free heads."""

import argparse
from collections import Counter
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash, visit
from rank_page_cover import Directory, split_size
from rfc_catalog_query import consistency_path, verify_consistency, verify_inclusion
from rfc_cold_hash_archive import Plan, Reader, suffix_words, write_archive
from rfc_consistency_budget import popcounts_through


def as_spans(positions):
    result = []
    for i in positions:
        if result and result[-1][1] == i:
            result[-1] = result[-1][0], i + 1
        else:
            result.append((i, i + 1))
    return tuple(result)


def geometry(size, spans):
    hidden = []
    if spans:
        visit(size, spans, lambda a, w: hidden.append((a, w)), lambda _: None, lambda a, b: None)
    return tuple(hidden)


class Shape:
    def __init__(self, size):
        self.n = size

    @staticmethod
    def subroot(start, size):
        return start, size


def native_optima(n, batch, *, windows):
    """Every subset of actual native proper digests, with all public prefix heads free."""
    demands = set()
    for size in range(1, n + 1):
        for mask in range(1, 1 << size):
            selected = [i for i in range(size) if mask & (1 << i)]
            spans = as_spans(selected)
            if (len(spans) if windows else len(selected)) <= batch:
                demands.add(geometry(size, spans))
        for old in range(size + 1):
            demands.add(consistency_path(Shape(size), old))
    universe = set()

    def collect(start, width):
        if start and width > 1 and (start, width) not in universe:
            universe.add((start, width))
            middle = split_size(width)
            collect(start, middle)
            collect(start + middle, width - middle)

    for demand in demands:
        for start, width in demand:
            collect(start, width)
    nodes = sorted(universe, key=lambda pair: pair[1])
    index = {node: i for i, node in enumerate(nodes)}
    parts = []
    for a, w in nodes:
        m = split_size(w)
        parts.append((index.get((a, m)), index.get((a + m, w - m))))
    priced = [tuple(index[x] for x in demand if x in index) for demand in demands]
    best = [len(nodes)] * (n + 1)
    for mask in range(1 << len(nodes)):
        values = []
        for i, (l, r) in enumerate(parts):
            values.append(0 if mask & (1 << i) else
                          1 + (values[l] if l is not None else 0)
                          + (values[r] if r is not None else 0))
        worst = max(sum(values[j] for j in demand) for demand in priced)
        best[worst] = min(best[worst], mask.bit_count())
    for i in range(1, n + 1):
        best[i] = min(best[i], best[i - 1])
    return dict(candidate_nodes=len(nodes), candidate_caches=1 << len(nodes), auxiliary=best)


def build_inputs(raw):
    tree = Directory(TreeHash, True)
    leaves = []
    for row in raw:
        leaves.append(TreeHash.leaf(row))
        tree.append_leaf(leaves[-1])
    return tree, leaves


def rejected(check):
    try:
        check()
    except (ValueError, TypeError):
        return
    raise AssertionError('malformed proof or query accepted')


def exercise(tree, leaves, config, *, small=False):
    plan = Plan.choose(len(leaves), *config[:2], windows=config[2])
    rng = Random(99413)
    counts = Counter()
    maxima = Counter()
    queries = Counter()
    with TemporaryDirectory() as work:
        pp, sp = Path(work) / 'perfect', Path(work) / 'suffix'
        sequence = sha256()

        def head(size, root):
            assert root == tree.at(size).root
            sequence.update(root)

        with pp.open('xb') as perfect, sp.open('xb') as suffix:
            carries, folds = write_archive(plan, leaves, perfect, suffix, head)
        assert carries == len(leaves) - len(leaves).bit_count()
        assert folds == sum(i.bit_count() - 1 for i in range(1, len(leaves) + 1))
        sparse_pp, sparse_sp = Path(work) / 'perfect-final', Path(work) / 'suffix-final'
        issued = []
        with sparse_pp.open('xb') as perfect, sparse_sp.open('xb') as suffix:
            sparse_carries, sparse_folds = write_archive(plan, leaves, perfect, suffix,
                    lambda n, h: issued.append((n, h)), issued=lambda n: n == len(leaves))
        assert issued == [(len(leaves), tree.at(len(leaves)).root)]
        assert (pp.read_bytes(), sp.read_bytes()) == (sparse_pp.read_bytes(), sparse_sp.read_bytes())
        assert sparse_carries == carries
        assert sparse_folds == (len(leaves).bit_count() - 1 +
                sum(max(0, n.bit_count() - 2 - plan.suffix_allowance) for n in range(1, len(leaves))))
        with pp.open('rb') as perfect, sp.open('rb') as suffix:
            reader = Reader(plan, leaves.__getitem__, perfect, suffix)
            rejected(lambda: reader.cut(len(leaves) + 1))
            rejected(lambda: reader.cut(0).frontier(((0, 1),)))

            def check(cut, role):
                assert cut.fresh <= plan.budget, (plan, cut.n, cut.fresh, role)
                queries[role] += 1
                counts[role] += cut.fresh
                maxima[role] = max(maxima[role], cut.fresh)

            picks = set(range(1, len(leaves) + 1)) if small else {
                len(leaves), *[rng.randint(1, len(leaves)) for _ in range(50)],
                *[x for h in range(len(leaves).bit_length()) for x in (1 << h, (1 << h) - 1)
                  if 1 <= x <= len(leaves)]}
            assert reader.cut(0).consistency(0) == ()
            for n in sorted(picks):
                expected = tree.at(n)
                selected = range(n) if small else {0, n - 1, rng.randrange(n)}
                for i in selected:
                    cut = reader.cut(n)
                    proof = cut.inclusion(i)
                    verify_inclusion(n, i, leaves[i], expected.root, proof)
                    if proof and i == 0:
                        broken = (bytes(x ^ 1 for x in proof[0]), *proof[1:])
                        rejected(lambda: verify_inclusion(n, i, leaves[i], expected.root, broken))
                    check(cut, 'inclusion')
                olds = range(n + 1) if small else {0, n, n - 1, rng.randrange(n), 1 << (n.bit_length() - 1)}
                for old in olds:
                    cut = reader.cut(n)
                    proof = cut.consistency(old)
                    assert proof == consistency_path(expected, old)
                    verify_consistency(old, n, tree.at(old).root, expected.root, proof)
                    check(cut, 'consistency')
                requests = set()
                if small and n <= 9:
                    for mask in range(1, 1 << n):
                        ids = tuple(i for i in range(n) if mask & (1 << i))
                        spans = as_spans(ids) if plan.windows else tuple((i, i + 1) for i in ids)
                        if len(spans) <= plan.queries:
                            requests.add(spans)
                elif plan.windows:
                    # Cover both widely separated small windows and long raw replay.
                    for _ in range(6):
                        endpoints = sorted(rng.sample(range(n + 1), min(2 * plan.queries, (n + 1) // 2 * 2)))
                        requests.add(tuple(zip(endpoints[::2], endpoints[1::2])))
                else:
                    for _ in range(6):
                        ids = sorted(rng.sample(range(n), min(n, plan.queries)))
                        requests.add(tuple((i, i + 1) for i in ids))
                for spans in requests:
                    cut = reader.cut(n)
                    proof = cut.frontier(spans)
                    nodes = iter(proof)
                    assert visit(n, spans, lambda a, w: next(nodes), leaves.__getitem__, TreeHash.join) == expected.root
                    assert next(nodes, None) is None
                    check(cut, 'windows' if plan.windows else 'points')
            assert pp.stat().st_size + sp.stat().st_size == 32 * (plan.perfect_words + plan.suffix_words)
    return dict(plan=asdict(plan), carries=carries, folds=folds, final_cut_only_folds=sparse_folds,
                head_stream=sequence.hexdigest(),
                same_budget_full_perfect_words=carries + suffix_words(popcounts_through(len(leaves)),plan.budget),
                verified=dict(queries), fresh=dict(counts), worst_fresh=dict(maxima))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus', type=Path)
    parser.add_argument('--verifier', type=Path)
    parser.add_argument('--ct-log')
    args = parser.parse_args()
    if args.corpus:
        from source_public_sample import load
        data = args.corpus.read_bytes()
        sample = load(data, args.verifier, args.ct_log)
        assert sample.base == 0
        leaves = [TreeHash.leaf(row) for row in sample.rows]
        rows = [exercise(sample.tree, leaves, config) for config in
                ((0, 1, False), (8, 1, False), (16, 1, False), (64, 1, False),
                 (64, 8, False), (64, 4, True))]
        return dict(native_signed_size=sample.signed_size, native_prefix_size=len(leaves),
                    prefix_root=sample.tree.at(len(leaves)).root.hex(), corpus_sha256=sha256(data).hexdigest(),
                    raw_digest_words=len(leaves), results=rows)
    tree, leaves = build_inputs([i.to_bytes(2, 'big') for i in range(65)])
    rows = [exercise(tree, leaves, (t, k, w), small=True)
            for t in (0, 2, 3, 6, 11, 19, 63, 64) for k, w in ((1, False), (3, False), (2, True))]
    opt = {}
    for n in (8, 12):
        for k, w in ((1, False), (2, False), (2, True)):
            exact = native_optima(n, k, windows=w)
            for t, optimum in enumerate(exact['auxiliary']):
                plan = Plan.choose(n, t, k, windows=w)
                assert optimum <= plan.perfect_words + plan.suffix_words
            opt[f'{n}-{k}-{int(w)}'] = exact
    return dict(cases=rows, exhaustive=opt)


if __name__ == '__main__':
    print(json.dumps(main(), sort_keys=True))
