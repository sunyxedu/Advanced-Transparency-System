"""Exhaustively price raw subsets, native boundaries and their shared literal dependencies."""

from itertools import product
from random import Random

from dual_native_cut import Expressions
from purchased_view_cut import Terms, exact_raw, solve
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


def check():
    rng = Random(1903)
    totals = dict(scenarios=0, admissible_raw_subsets=0, native_plans=0, strict_vs_raw_first=0)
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
                for chosen in raw:
                    packet, _ = terms.fixed(chosen)
                    assert len(packet) == min(size for size, used in native if used <= chosen)
                expected = min(r + s for chosen, r in raw.items() for s, used in native if used <= chosen)
                plan = solve(cover, required, terms)
                assert len(plan.raw) + len(plan.native) == expected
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
    print(totals)


if __name__ == '__main__':
    check()
