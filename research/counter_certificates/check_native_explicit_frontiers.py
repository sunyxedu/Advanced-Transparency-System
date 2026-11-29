"""Check logical addresses against the stock native reader and RFC SUBPROOF."""

from fractions import Fraction
from random import Random
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from laminar_rank_log import frontier
from native_explicit_frontiers import RfcCalendar, compile_explicit_frontiers
from raw_rfc_lifetimes import RawPlan
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


def stock(plan, batches, consistency, points):
    # Invert the physical build spans; this oracle has no peak arithmetic.
    by_span = {}
    for i, (first, size) in enumerate(zip(plan._first, plan._size, strict=True)):
        date = plan.birth[i] if size & (size - 1) else None
        by_span[date, first, size] = i

    direct = [0] * len(plan.values)
    returned = [0] * plan.n
    nonempty = joins = point_operands = consistency_operands = 0

    def cut(issue, weight):
        def operand(start, size):
            date = issue if size & (size - 1) else None
            i = by_span[date, start, size]
            direct[i] += weight
            return plan.values[i]

        if issue is None:
            return SimpleNamespace(n=0, root=TreeHash.empty, subroot=operand)
        return SimpleNamespace(n=plan.dates[issue], root=plan.roots[issue], subroot=operand)

    # Independently rehash unissued old roots from original leaf digests.
    def old_root(n):
        if n == 0:
            return TreeHash.empty
        end = n
        suffix = None
        while end:
            width = end & -end
            peak = plan.values[by_span[None, end - width, width]]
            suffix = peak if suffix is None else TreeHash.join(peak, suffix)
            end -= width
        return suffix

    for issue, positions, weight in batches:
        proof = frontier(cut(issue, weight), positions)
        if positions:
            nonempty += weight
            joins += weight * (len(proof) // 32 + len(positions) - 1)
            for position in positions:
                returned[position] += weight
    for old, issue, weight in consistency:
        held = cut(issue, weight)
        proof = consistency_path(held, old)
        verify_consistency(old, held.n, old_root(old), held.root, proof)
        consistency_operands += weight * len(proof)
    for issue, position, weight in points:
        held = cut(issue, weight)
        proof = inclusion_path(held, position)
        leaf = plan.values[by_span[None, position, 1]]
        verify_inclusion(held.n, position, leaf, held.root, proof)
        point_operands += weight * len(proof)
    return direct, dict(returned=returned, nonempty=nonempty, consistency_operands=consistency_operands,
                        point_operands=point_operands, fixed_outer=joins)


def compare(plan, batches, consistency=(), points=()):
    expected = stock(plan, batches, consistency, points)
    # Compact positions and the two job streams may be single-pass iterators.
    jobs = ((held, iter(positions), weight) for held, positions, weight in batches)
    calendar = RfcCalendar(iter(plan.dates))
    assert calendar.spine_starts == plan.spine_starts and calendar.perfect_count == plan.perfect_count
    actual = compile_explicit_frontiers(calendar, jobs, iter(consistency), points=iter(points))
    assert actual == expected, (plan.dates, batches, consistency, points, actual, expected)


def check():
    for dates in [(0,), (2, 2), (3, 1), (True,), (1 << 63,)]:
        try:
            RfcCalendar(dates)
        except ValueError:
            continue
        raise AssertionError(dates)
    compare(RawPlan([], []), [(None, (), Fraction(1, 2))], [(0, None, 7)])
    plans = [RawPlan([i.to_bytes(2, 'big') for i in range(12)], range(1, 13)),
             RawPlan([b'repeated'] * 12, [1, 3, 4, 7, 9, 10, 12])]
    batches_tested = consistency_tested = point_tested = 0
    for plan in plans:
        for e, n in enumerate(plan.dates):
            for mask in range(1 << n):
                positions = [p for p in range(n) if mask >> p & 1]
                compare(plan, [(e, positions, 1)])
                batches_tested += 1
            for old in range(n + 1):
                compare(plan, [], [(old, e, Fraction(2, 3))])
                consistency_tested += 1
            for p in range(n):
                compare(plan, [], points=[(e, p, Fraction(3, 4))])
                point_tested += 1

    rng = Random(720974)
    for n in [1, 2, 7, 15, 17, 31, 32, 33, 63, 65, 95, 127, 128, 129, 255, 257]:
        dates = sorted({n, *rng.sample(range(1, n + 1), min(n, 17))})
        plan = RawPlan([bytes([((p // 8) % 4) ^ (p % 2)]) for p in range(n)], dates)
        batches = [(None, (), 5)]
        consistency = [(0, None, 1)]
        points = []
        for e, held in enumerate(dates):
            candidates = [(), (0,), (held - 1,), tuple(range(held)), tuple(range(0, held, 2))]
            for _ in range(10):
                candidates.append(tuple(sorted(rng.sample(range(held), rng.randrange(held + 1)))))
            for selected in candidates:
                batches.append((e, selected, Fraction(rng.randrange(8), rng.randrange(1, 6))))
            for old in range(held + 1):
                consistency.append((old, e, Fraction(rng.randrange(8), rng.randrange(1, 5))))
            points.extend((e, p, Fraction((2 * p + 1) % 5, e + 1)) for p in range(held))
        rng.shuffle(batches)
        rng.shuffle(consistency)
        rng.shuffle(points)
        compare(plan, batches, consistency, points)
        batches_tested += len(batches)
        consistency_tested += len(consistency)
        point_tested += len(points)

    for batches, consistency in [([(None, [0], 1)], ()), ([(0, [-1], 1)], ()),
                                 ([(0, [1], 1)], ()), ([(4, [0, 0], 1)], ()),
                                 ([(4, [2, 1], 0)], ()), ([(-1, (), 1)], ()),
                                 ([(True, (), 1)], ()), ([(0, (), -1)], ()),
                                 ([], [(1, None, 1)]), ([], [(2, 0, 1)]),
                                 ([], [(-1, 0, 0)]), ([], [(0, 0, -1)])]:
        try:
            compile_explicit_frontiers(plans[0], batches, consistency)
        except ValueError:
            continue
        raise AssertionError((batches, consistency))
    for jobs in [[(None, 0, 1)], [(0, 1, 1)], [(0, 0, -1)], [(0, False, 1)]]:
        try:
            compile_explicit_frontiers(plans[0], [], points=jobs)
        except ValueError:
            continue
        raise AssertionError(jobs)
    print(batches_tested, 'explicit compact proofs,', point_tested, 'ordinary RFC points and',
          consistency_tested, 'RFC consistency paths matched at every logical raw address')


if __name__ == '__main__':
    check()
