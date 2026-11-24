"""Exhaustively price raw subsets, native boundaries and their shared literal dependencies."""

from fractions import Fraction
from itertools import product
from random import Random

from dual_native_cut import Expressions
from historical_raw_prices import Archive
from purchased_view_cut import Terms, exact_raw, reduced_closure, solve
from rank_integer_flow import SparseClosure
from purchased_view_curve import supported
from reader_raw_cover import RawCover, read_cover
from reader_record_prices import Records


def native_options(terms):
    def visit(i):
        v = terms.tree.nodes[i]
        if v.opaque is not None:
            yield len(v.opaque), set(), set()
        if v.prefix is not None:
            for kids in product(*(visit(j) for j in v.children)):
                size = len(v.prefix) + sum(item[0] for item in kids)
                used = {terms.purchases[i]} if i in terms.purchases else set()
                yield size, {i}.union(*(item[1] for item in kids)), used.union(*(item[2] for item in kids))
    return [(size, used) for size, seen, used in visit(terms.root) if terms.required <= seen]


def raw_options(cover, v):
    # Enumerate ALL skip/fork/full choices independently of exact_raw and the graph.
    yield 1, frozenset()
    yield len(cover._full(v.start, v.end)), frozenset(range(v.start, v.end))
    if v.left is not None:
        for (left, ls), (right, rs) in product(raw_options(cover, v.left), raw_options(cover, v.right)):
            yield 1 + left + right, ls | rs


def expression(rng, n, required):
    tree = Expressions()
    leaves = []
    uses = {}
    for j in range(4):
        p = rng.randrange(n)
        i = tree.add(b'A' * rng.randrange(2, 50), b'P')
        uses[i] = p
        leaves.append(i)
    # One unconditional native form, one optional, plus a pruned opaque-only sibling.
    a = tree.add(None, b'F', leaves[:2])
    b = tree.add(b'H' * rng.randrange(5, 60), b'F', leaves[2:])
    opaque = tree.add(b'H' * 33)
    root = tree.add(b'H' * 33, b'F', (a, b, opaque))
    return Terms(tree, root, {b} if required else set(), uses)


def check_reductions(rng):
    for _ in range(300):
        graph = SparseClosure()
        n = rng.randrange(1, 10)
        for _ in range(n):
            graph.node(rng.randrange(-3, 4))
        graph.arcs = [(i, j) for i in range(n) for j in range(n) if rng.randrange(8) == 0]
        graph.fixed = [(i, rng.choice((False, True))) for i in range(n) if rng.randrange(6) == 0]
        feasible = []
        for assignment in product((False, True), repeat=n):
            if all(not assignment[i] or assignment[j] for i, j in graph.arcs) and all(
                    assignment[i] == value for i, value in graph.fixed):
                feasible.append((sum(v for v, active in zip(graph.costs, assignment) if active), assignment))
        if feasible:
            price, maximal, _, _ = reduced_closure(graph)
            best = min(v for v, _ in feasible)
            optimal = [S for v, S in feasible if v == best]
            assert price == best and maximal == list(map(any, zip(*optimal)))
        else:
            try:
                reduced_closure(graph)
            except ValueError:
                continue
            raise AssertionError('infeasible hard implications survived')


def check():
    rng = Random(1903)
    totals = dict(scenarios=0, admissible_raw_subsets=0, native_plans=0, strict_vs_raw_first=0, strict_vs_both_lexicographic=0)
    for n in range(1, 9):
        rows = [(b'common' * (7 + i % 3) if i % 4 else rng.randbytes(11)) for i in range(n)]
        for model in (None, Records(rows)):
            for q in range(6):
                required = {p for p in range(n) if rng.randrange(4) == 0}
                cover = RawCover(rows, required, record_model=model)
                raw = {}
                for size, chosen in raw_options(cover, cover.root):
                    if required <= chosen:
                        raw[chosen] = min(raw.get(chosen, size), size)
                for chosen, size in raw.items():
                    packet = exact_raw(cover, chosen)
                    assert len(packet) == size and read_cover(n, 0, cover.root.digest, packet) == {
                        i: rows[i] for i in chosen}
                terms = expression(rng, n, q % 2 == 0)
                native = native_options(terms)
                pruned = terms.prune()
                for chosen in raw:
                    packet, _ = terms.fixed(chosen)
                    assert len(packet) == len(pruned.fixed(chosen)[0]) == min(
                        size for size, used in native if used <= chosen)
                pairs = {(r, s) for chosen, r in raw.items() for s, used in native if used <= chosen}
                expected = min(r + s for r, s in pairs)
                r_first = min(pairs)
                n_first = min(pairs, key=lambda pair: pair[::-1])
                totals['strict_vs_both_lexicographic'] += expected < min(sum(r_first), sum(n_first))
                plan = solve(cover, required, terms)
                dense = solve(cover, required, terms, sparse=False)
                assert len(plan.raw) + len(plan.native) == expected == len(dense.raw) + len(dense.native)
                native_span = len(terms.fixed(required)[0]) - len(terms.fixed(range(n))[0])
                raw_span = cover.root.all_cost - cover.cost(0)
                lex_r = solve(cover, required, terms, raw_weight=native_span + 1)
                lex_n = solve(cover, required, terms, native_weight=raw_span + 1)
                assert (len(lex_r.raw), len(lex_r.native)) == r_first
                assert (len(lex_n.raw), len(lex_n.native)) == n_first
                if q < 2:
                    # Every extreme point is the unique optimum for an open interval of slopes.
                    # A rational midpoint between successive pairwise ties covers every such interval.
                    steps = {0}
                    pareto = []
                    for p in sorted(pairs):
                        if not pareto or p[1] < pareto[-1][1]:
                            pareto.append(p)
                    for a, b in product(pareto, repeat=2):
                        if a[0] < b[0]:
                            steps.add(Fraction(a[1] - b[1], b[0] - a[0]))
                    steps = sorted(steps)
                    slopes = [(l + r) / 2 for l, r in zip(steps, steps[1:])] + [steps[-1] + 1]
                    extremes = {min(pareto, key=lambda p: slope * p[0] + p[1]) for slope in slopes}
                    curve, _ = supported(cover, required, terms)
                    assert set(curve) == extremes and len(curve) <= 1 + len(set(terms.purchases.values()) - required)
                if q == 0:
                    for rw, nw in ((3, 1), (1, 5)):
                        weighted = solve(cover, required, terms, raw_weight=rw, native_weight=nw)
                        assert rw * len(weighted.raw) + nw * len(weighted.native) == min(
                            rw * r + nw * s for chosen, r in raw.items() for s, used in native if used <= chosen)
                assert plan.vertices <= dense.vertices and plan.implications <= dense.implications
                assert read_cover(n, 0, cover.root.digest, plan.raw) == {p: rows[p] for p in plan.bought}
                raw_first = cover.encode(0)
                acquired = read_cover(n, 0, cover.root.digest, raw_first).keys()
                sequential = len(raw_first) + len(terms.fixed(acquired)[0])
                assert expected <= sequential
                totals['scenarios'] += 1
                totals['admissible_raw_subsets'] += len(raw)
                totals['native_plans'] += len(native)
                totals['strict_vs_raw_first'] += expected < sequential
                assert len(solve(cover, required).raw) == len(raw_first)
    assert totals['strict_vs_raw_first']
    rows = [b'common fixture ' + bytes([p % 251]) for p in range(1025)]
    cover = RawCover(rows, {77})
    tree = Expressions()
    root = tree.add(b'H' * 33, b'P')
    terms = Terms(tree, root, set(), {root: 772})
    small = solve(cover, {77}, terms)
    large = solve(cover, {77}, terms, sparse=False)
    assert len(small.raw) + len(small.native) == len(large.raw) + len(large.native)
    assert small.vertices == 5 and large.vertices == 3074 and small.implications < 10
    archive = Archive()
    for body in rows:
        archive.append(body)
    for n in (1, 3, 7, 20, 74, 100, 771, 960, 1025):
        required = {min(77, n - 1)}
        needed = min(772, n - 1)
        native = Terms(tree, root, set(), {root: needed})
        actual = solve(archive.query(n, required), required, native)
        flat = solve(RawCover(rows[:n], required, record_model=Records(rows[:n])), required, native)
        assert flat.raw == actual.raw and flat.native == actual.native
    check_reductions(rng)
    print(dict(**totals, reduced_closures=300, historical_price_roots=9, two_relevant_of_1025=[small.vertices, large.vertices]))


if __name__ == '__main__':
    check()
