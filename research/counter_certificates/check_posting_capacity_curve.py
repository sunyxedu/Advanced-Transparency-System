"""Check every positive append fee against actual wires and independent enumeration of feasible old shapes."""

from itertools import combinations, product
from random import Random

from check_ordinal_posting_guards import possible
from check_untyped_rfc_extension import skeleton
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from posting_capacity_curve import Curve
from rank_page_cover import Directory
import universal_posting_append as upa
from vindex_history import leaf


def brute(curve, start, horizon):
    if not curve.n:
        return [0] * horizon
    m = len(curve.heights)
    maximum = (curve.last - start).bit_length()
    alternatives = [h[::-1] for h in combinations(range(maximum), m)]
    shape = [{h: skeleton(h[::-1], k) for h in alternatives} for k in range(1, horizon + 1)]
    options = [[('min', d) for d in range(h + 1)] + [('equal', h)] for h in curve.heights]
    minimum = [1 << 60] * horizon
    for choices in product(*options):
        ends = [p if kind == 'equal' else None for (kind, _), p in zip(choices, curve.ends, strict=True)]
        feasible = [h for h in alternatives if possible(h, choices, start, curve.last, ends)]
        assert tuple(curve.heights) in feasible
        size = 5 + len(varint(curve.last)) + sum(1 + 32 * d + (len(varint(p)) if p is not None else 32)
                                                 for (_, d), p in zip(choices, ends, strict=True))
        for i, table in enumerate(shape):
            if any(table[h] != table[feasible[0]] for h in feasible):
                break
            minimum[i] = min(minimum[i], size)
    return minimum


def fixture(n, start, rng, step):
    tree = Directory(TreeHash, True)
    p = start - 1
    positions = []
    for _ in range(n):
        p += 1 if step is None else rng.choice(step)
        positions.append(p)
        tree.append_leaf(leaf(p))
    return tree, positions


def check():
    rng = Random(731009)
    compared = generated = brute_prices = 0
    for start, step in ((0, None), (115, (1, 1, 2, 7)), (16261, (1, 3, 60)), (1 << 58, (1, 7, 28))):
        tree, positions = fixture(400, start, rng, step)
        for n in range(106):
            cut = tree.at(n)
            c = Curve(n, positions, start)
            bound = 2 * n + 3
            counted = Curve.from_spine(n, c.ends, c.last, start)
            assert counted.tiers == c.tiers
            if n <= 16 and step in (None, (1, 1, 2, 7)):
                independent = brute(c, start, bound)
                assert [c.fee(k) for k in range(1, bound + 1)] == independent
                brute_prices += bound
            for k in range(1, bound + 1):
                actual = upa.make(cut, positions, k, start=start)
                assert len(actual) == c.fee(k)
                compared += 1
            for i, t in enumerate(c.tiers):
                k = t.first
                packet = c.packet(cut, k)
                opened = upa.open_old(cut.root if n else None, start, positions[n], packet)
                assert opened.max_appends == t.last and len(packet) == t.price
                assert c.capacity(t.price) == t.last
                if t.price:
                    assert c.capacity(t.price - 1) == (c.tiers[i - 1].last if i else 0)
                limit = min(t.last if t.last is not None else bound, bound)
                ks = [0, k, limit]
                assert opened.roots(positions[n + limit], positions[n:n + limit], ks) == [
                    tree.at(n + z).root if n + z else None for z in ks]
                generated += 1
    for h in range(1, 64):
        c = Curve.from_spine((1 << h) + 1, [(1 << h) - 1], 1 << h)
        assert len(c.tiers) == h and c.tiers[-1].last is None
        assert c.fee((1 << 64) - 1) == c.tiers[-1].price
    print(dict(per_suffix_serialized_prices=compared, reconstructed_tier_packets=generated,
               exhaustive_grammar_optima=brute_prices, output_lower_bound_families=63))


if __name__ == '__main__':
    check()
