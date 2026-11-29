"""Check the sparse-to-dense compiler against independently read native Merkle paths."""

from fractions import Fraction
from random import Random
from types import SimpleNamespace
from unittest.mock import patch

import native_sparse_frontiers as sparse
from check_native_explicit_frontiers import stock
from native_explicit_frontiers import RfcCalendar, compile_explicit_frontiers
from raw_rfc_audit_batch import Addresses, frontier
from raw_rfc_lifetimes import RawPlan
from rfc_catalog_query import consistency_path, inclusion_path


class Once:
    def __init__(self, data):
        self.data = data
        self.used = False

    def __iter__(self):
        assert not self.used, 'attempt to reopen a consumed job or position stream'
        self.used = True
        return iter(self.data)


def nonzero(values):
    return {i: v for i, v in enumerate(values) if v}


def compare(plan, batches, consistency=(), points=(), *, switch=None):
    canonical = stock(plan, batches, consistency, points)
    dense = compile_explicit_frontiers(plan, batches, consistency, points=points)
    assert canonical == dense
    direct, meta = dense
    expected = nonzero(direct), dict(meta, returned=nonzero(meta['returned']))
    lists = [Once(positions) for _, positions, _ in batches]
    stream = Once((issue, target, weight) for (issue, _, weight), target in zip(batches, lists, strict=True))
    with patch.object(sparse, 'compile_explicit_frontiers', wraps=compile_explicit_frontiers) as sweep:
        actual = sparse.compile_sparse_frontiers(plan, stream, Once(consistency), points=Once(points))
    assert actual == expected
    assert all(t.used for t in lists)
    if switch is not None:
        assert sweep.call_count == int(switch), (sweep.call_count, switch)


def huge_irregular():
    base = 1 << 60
    n = base + 37
    calendar = RfcCalendar([5, base, n])
    positions = (0, (1 << 34) + 17, base - 1, base, n - 1)
    olds = (base + 32, (1 << 59) + 3)
    cut = Addresses(n)
    hidden = frontier(n, positions)
    siblings = inclusion_path(cut, base + 34)
    words = [span for old in olds for span in consistency_path(cut, old)]

    # Index the issued right-comb suffixes by explicitly merging the peaks.
    fringe = {}
    merged = 0
    rest = n
    while rest:
        width = rest & -rest
        rest -= width
        merged += width
        if merged != width:
            fringe[rest, merged] = calendar.perfect_count + calendar.spine_starts[2] + len(fringe)

    def address(start, width):
        if width & (width - 1):
            return fringe[start, width]
        # Count the finished subtrees of each height strictly before this end.
        previous = start + width - 1
        return sum(previous >> k for k in range(previous.bit_length())) + width.bit_length() - 1

    expected = {}
    for spans, weight in (([*hidden, *((p, 1) for p in positions)], 3), (siblings, 5), (words, 7)):
        for span in spans:
            i = address(*span)
            expected[i] = expected.get(i, 0) + weight
    with patch.object(sparse, 'compile_explicit_frontiers', side_effect=AssertionError('dense allocation')):
        actual, meta = sparse.compile_sparse_frontiers(calendar, [(2, Once(positions), 3)],
                                                      [(old, 2, 7) for old in olds], points=[(2, base + 34, 5)])
    assert actual == expected
    assert meta == dict(returned=dict.fromkeys(positions, 3), nonempty=3,
                        fixed_outer=3 * (len(hidden) + len(positions) - 1),
                        point_operands=5 * len(siblings), consistency_operands=7 * len(words))


def check():
    rng = Random(14865)
    calls = 0
    empty = RawPlan([], [])
    compare(empty, [(None, [], 3)], [(0, None, 8)], switch=False)
    plans = [RawPlan([p.to_bytes(2, 'big') for p in range(13)], range(1, 14)),
             RawPlan([b'tied'] * 13, [3, 7, 8, 9, 13])]
    for plan in plans:
        for e, n in enumerate(plan.dates):
            for mask in range(1 << min(n, 8)):
                positions = [p for p in range(n) if mask >> p & 1]
                compare(plan, [(e, positions, Fraction(3, 4))], switch=False)
                calls += 1
            for p in range(n):
                compare(plan, [], [(p, e, Fraction(5, 8))], [(e, p, Fraction(7, 9))])
                calls += 1
    plan = RawPlan([bytes([p % 3]) for p in range(127)], [1, 5, 27, 31, 63, 95, 127])
    issue = len(plan.dates) - 1
    # A dense job can finish past the limit without any remaining input rows.
    compare(plan, [(issue, range(plan.n), 1)], switch=False)
    # Force the handoff inside each of the three possible streams.
    compare(plan, [(issue, range(plan.n), 1), (0, [0], 7)], [(16, 3, 5)], [(1, 2, 9)], switch=True)
    compare(plan, [], [(24, 4, 2)], [(issue, i % 127, 1) for i in range(64)], switch=True)
    compare(plan, [], [(i, issue, 1) for i in range(127)], switch=True)
    compare(plan, [(issue, range(plan.n), 0)] * 12, [(i, issue, 0) for i in range(128)],
            [(issue, i, 0) for i in range(127)], switch=False)
    for _ in range(35):
        batches, pairs, points = [], [], []
        for j in range(rng.randrange(4, 60)):
            e = rng.randrange(len(plan.dates))
            n = plan.dates[e]
            rate = Fraction(rng.randrange(5), rng.randrange(1, 5))
            batches.append((e, tuple(sorted(rng.sample(range(n), rng.randrange(n + 1)))), rate))
            pairs.append((rng.randrange(n + 1), e, rate))
            points.append((e, rng.randrange(n), rate))
        compare(plan, batches, pairs, points)
        calls += len(batches) + len(pairs) + len(points)

    # A literal path works with calendar geometry and no H-sized raw arrays.
    n = 1 << 45
    geometry = SimpleNamespace(n=n, dates=(n,), perfect_count=2*n-1, spine_starts=(0, 0))
    with patch.object(sparse, 'compile_explicit_frontiers', side_effect=AssertionError('dense allocation')):
        direct, meta = sparse.compile_sparse_frontiers(geometry, [(0, Once([n-1]), 3), (0, range(10000), 0)],
                                                      [(0, 0, 1)], points=[(0, 0, 2)])
    assert len(direct) <= 91 and sum(direct.values()) == 46 * 3 + 45 * 2
    assert meta == dict(returned={n-1: 3}, nonempty=3, fixed_outer=135,
                        point_operands=90, consistency_operands=0)
    huge_irregular()
    # Invalid zero-mass input is checked on either side of the handoff.
    for prefix in ([], [(issue, range(plan.n), 1)]):
        for job, pairs, points in [([(issue, [5, 5], 0)], [], []), ([(None, [0], 0)], [], []),
                                   ([(issue, [False], 0)], [], []), ([], [(1, None, 0)], []),
                                   ([], [], [(issue, 127, 0)]), ([], [(0, 0, -1)], [])]:
            try:
                sparse.compile_sparse_frontiers(plan, [*prefix, *job], pairs, points=points)
            except ValueError:
                continue
            raise AssertionError((job, pairs, points))
    print(calls, 'explicit requests matched both literal and dense references, plus switching and single-pass cases')


if __name__ == '__main__':
    check()
