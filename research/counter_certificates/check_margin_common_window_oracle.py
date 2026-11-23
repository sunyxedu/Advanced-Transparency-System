"""Independent enumeration of complete NP forests, true-margin completions, and common negative cutsets."""

from random import Random
from hashlib import sha256

from check_margin_inference import candidates, fixture, proof_rows, subtree_options
from margin_native_cut import ProofTree
from margin_native_frontier import optimal_many, verify
from margin_tie_opening import read
import nested_postings as native


def mask(points):
    return sum(1 << p for p in set(points))


def bits(v):
    while v:
        b = v & -v
        yield b.bit_length() - 1
        v -= b


def available_forests(scope, trees):
    truth = {}
    for k, tree in trees.items():
        actual = mask(tree.where)
        menus = {(): 0}
        for packet in subtree_options(tree.root):
            if packet[0] != 2:
                continue
            observed = []
            for r in read(tree.root.ref, {}, packet):
                span = ((1 << (r.last + 1)) - 1) ^ ((1 << r.first) - 1)
                observed.append((span, (1 << r.first) | (1 << r.last), (actual & span).bit_count()))
            key = tuple(observed)
            menus[key] = min(menus.get(key, len(packet)), len(packet))
        truth[k] = menus
    assignments = []
    for option in candidates(scope):
        filled = {}
        for k in trees:
            fixed = mask(p for a, b in scope.fixed[k] for p in range(a, b))
            filled[k] = fixed | mask(option.get(k, ()))
        assignments.append(filled)
    return truth, assignments


def oracle(menus, assignments, keys, window):
    counter = [alt for alt in assignments if any(alt[k] & window for k in keys)]
    if not counter:
        return 0
    costs = {0: 0}
    for k, menu in menus.items():
        choices = {}
        for observation, price in menu.items():
            ruled = 0
            for j, alt in enumerate(counter):
                if any((alt[k] & span).bit_count() != size or alt[k] & ends != ends
                       for span, ends, size in observation):
                    ruled |= 1 << j
            choices[ruled] = min(choices.get(ruled, price), price)
        after = {}
        for before, sofar in costs.items():
            for remove, tariff in choices.items():
                full = before | remove
                after[full] = min(after.get(full, sofar + tariff), sofar + tariff)
        costs = after
    return costs[(1 << len(counter)) - 1]


def one_cut(scope, trees, keys, window):
    """Directly enumerate all column sets and pay targets' high positives and ordinary bad nodes."""
    terms = []
    for k, tree in trees.items():
        data = mask(tree.where)
        for r, price in zip(tree.nodes, tree.price, strict=True):
            ref = r.ref
            interior = (1 << ref.last) - (1 << (ref.first + 1))
            positive = interior & data
            zero = interior & ~data
            terms.append((positive, zero, k in keys and bool(interior & window), price))
    return min(sum(w for one, zero, target, w in terms if one & cut and (target or zero & ~cut))
               for cut in range(1 << scope.n) if window & ~cut == 0)


def split_gaps():
    """Both demanded sites are genuinely ambiguous header interiors with positive residual degree."""
    from margin_native_frontier import encode
    rows = [(1, 3, 5, 7, 9, 12, 15), (0, 2, 3, 5, 14), (0, 2, 3, 5, 16), (8, 10, 12, 14)]
    scope, _ = fixture(rows, 17)
    trees = proof_rows(rows)
    roots = {k: t.root.ref for k, t in trees.items()}
    witness = {0: encode(trees[0], {0})}
    verify(scope.fanout, roots, 0, 2, 3, set(range(17)) - {3, 5}, witness)
    verify(scope.fanout, roots, 0, 10, 11, {9, 10, 11, 13}, witness)
    known_upper = len(witness[0])
    assert known_upper == 115 and [scope.cols[p] for p in (2, 10)] == [2, 1]
    # A cheaper forest must leave the target root and at least one of these two different peer roots opaque.
    assert trees[0].price[0] == known_upper and trees[1].price[0] + trees[2].price[0] > known_upper
    for other in (1, 2):
        alt = list(map(set, rows))
        alt[0].difference_update([12])
        alt[0].add(2)
        alt[other].difference_update([2])
        alt[other].add(12)
        assert [sum(p in r for r in alt) for p in range(17)] == list(scope.fanout)
        assert all((min(r), max(r), len(r)) == (rows[k][0], rows[k][-1], len(rows[k])) for k, r in enumerate(alt))
        assert all(alt[k] == set(rows[k]) for k in range(4) if k not in (0, other))
    restricted = one_cut(scope, trees, [0], mask((2, 10)))
    assert restricted == 157
    return dict(positions=rows, demanded=[2, 10], unrestricted=known_upper, one_cut=restricted)


def run():
    rng = Random(20261124)
    checks = sparse = multikey = reused = shifted = 0
    split_counter = None
    for _ in range(1500):
        n = rng.randrange(5, 9)
        values = [tuple(p for p in range(n) if rng.getrandbits(1)) for _ in range(rng.randrange(2, 5))]
        scope, _ = fixture(values, n)
        if not scope.unknown:
            continue
        trees = proof_rows(values)
        keys = list(trees)
        rng.shuffle(keys)
        picked = keys[:rng.randrange(1, len(keys) + 1)]
        common = ((1 << n) - 1) ^ mask(p for k in picked for p in values[k])
        gaps = []
        p = 0
        while p < n:
            if not (common >> p & 1):
                p += 1
                continue
            end = p + 1
            while end < n and common >> end & 1:
                end += 1
            gaps.append(list(range(p, end)))
            p = end
        if not gaps:
            continue
        menu, options = available_forests(scope, trees)
        window = rng.choice(gaps)
        selected = mask(window)
        if len(window) >= 3:
            selected &= ~(1 << window[1])
            sparse += 1
        optimum = one_cut(scope, trees, picked, selected)
        expected = oracle(menu, options, picked, selected)
        assert optimum == expected, (values, picked, selected, optimum, expected)
        entire = mask(window)
        same_oracle = expected if entire == selected else oracle(menu, options, picked, entire)
        result = optimal_many(scope, trees, picked, window[0], window[-1] + 1)
        assert result.cost == same_oracle
        roots = {k: t.root.ref for k, t in trees.items()}
        for k in picked:
            verify(scope.fanout, roots, k, window[0], window[-1] + 1, result.columns, result.packets)
        if shifted < 64 and same_oracle:
            offset = 1 << 36
            moved = {}
            for k, points in enumerate(values):
                if points:
                    group = native.Group()
                    for p in points:
                        group.append(native.Node.single(offset + p, sha256(bytes([p])).digest()))
                    moved[k] = ProofTree(group.root())
            assert optimal_many(scope, moved, picked, window[0], window[-1] + 1, base=offset).cost == same_oracle
            shifted += 1
        checks += 1
        if len(picked) > 1:
            multikey += 1
            independent = sum(one_cut(scope, trees, [k], selected) for k in picked)
            reused += optimum < independent
        # The same mask can fail outside a common actual gap. Find an explicit counterexample to unrestricted extension.
        if split_counter is None and len(gaps) >= 2:
            separate = (1 << gaps[0][-1]) | (1 << gaps[-1][0])
            limited = one_cut(scope, trees, picked, separate)
            exact = oracle(menu, options, picked, separate)
            if limited != exact:
                split_counter = dict(positions=values, keys=picked, W=list(bits(separate)), exact=exact, one_cut=limited)
    return dict(checked=checks, noncontiguous_within_one_gap=sparse, multikey=multikey, absolute_shift=shifted,
                strictly_shared=reused, outside_common_gap=split_counter, internal_split_counterexample=split_gaps())


if __name__ == "__main__":
    print(run())
