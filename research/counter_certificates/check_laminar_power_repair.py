"""Check greedy determinant isolation against every feasible term of tiny laminar minors."""

from fractions import Fraction
from itertools import combinations, permutations
from random import Random

from check_laminar_window_repair import example
from laminar_power_repair import BinaryPowers, Powers, PrimePowers, greedy_minor
from laminar_window_repair import Codec, Demand


def check_minors():
    rng = Random(614720)
    total = infeasible = 0
    for trial in range(48):
        n = rng.randint(2, 7)
        queue = [(0, n)]
        ds = []
        while queue:
            lo, hi = queue.pop()
            if rng.randrange(3) or not ds:
                ds.append(Demand(lo, hi, rng.randint(0, min(4, hi - lo))))
            if hi-lo > 1:
                middle = rng.randrange(lo + 1, hi)
                queue.extend([(lo, middle), (middle, hi)])
        layout = Powers(n, ds)
        bound = layout.integer_bound(1 << 256)
        for a, b in combinations(layout.rows, 2):
            if max(a.lo, b.lo) < min(a.hi, b.hi):
                assert a.weight != b.weight
                if (a.lo, a.hi) != (b.lo, b.hi):
                    assert (a.weight < b.weight) == (a.lo <= b.lo and a.hi >= b.hi)
        for k in range(1, min(4, len(layout.rows)) + 1):
            for rows in combinations(layout.rows, k):
                for cols in combinations(range(n), k):
                    costs = []
                    for assignment in permutations(cols):
                        if all(row.lo <= col < row.hi for row, col in zip(rows, assignment)):
                            cost = sum(row.weight * (col-row.lo) for row, col in zip(rows, assignment))
                            costs.append((cost, assignment))
                    chosen = greedy_minor(rows, cols)
                    if not costs:
                        assert chosen is None
                        infeasible += 1
                    else:
                        costs.sort()
                        assert chosen == costs[0][1]
                        assert len(costs) == 1 or costs[0][0] < costs[1][0]
                        assert len(costs) == 1 or costs[-1][0] > costs[-2][0]
                        normalized = 0
                        for degree, assignment in costs:
                            inversions = sum(a > b for a, b in combinations(assignment, 2))
                            magnitude = 1 << (degree - costs[0][0])
                            normalized += -magnitude if inversions % 2 else magnitude
                        assert normalized % 2 == 1
                        if any(k == d and all(span[0] <= r.lo and r.hi <= span[1] for r in rows)
                               for span, d in layout.requirements.items()):
                            assert abs(normalized) <= bound
                        total += 1
        # Independent column matching verifies every retained local demand.
        for span, d in layout.requirements.items():
            for cols in combinations(range(*span), d):
                assert any(greedy_minor(rows, cols) is not None for rows in combinations(layout.local(span), d))
    return total, infeasible


def rejected(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError('unexpected success')


def exercise(codec, iterations):
    rng = Random(654)
    field = codec.field
    queries = 0
    for _ in range(iterations):
        original = [rng.randrange(field.size) for _ in range(codec.plan.size)]
        if original:
            original[0] = field.size - 1
        broadcast = codec.encode(iter(original))
        for d in codec.plan.demands:
            exact = tuple(original[d.lo:d.hi])
            packet = codec.local_packet(d, broadcast)
            for e in range(min(d.erasures, len(exact)) + 1):
                for s in range(min(d.errors, len(exact) - e) + 1):
                    chosen = rng.sample(range(len(exact)), e + s)
                    cache = list(exact)
                    for j in chosen[:e]:
                        cache[j] = None
                    for j in chosen[e:]:
                        cache[j] = (cache[j] + rng.randrange(1, field.size)) % field.size
                    assert codec.decode_local(d, cache, packet) == exact
                    queries += 1
            rejected(codec.decode_local, d, list(exact), packet + b'\0')
    return queries


def check_codes():
    from unittest.mock import patch

    ds = example()
    layout = Powers(16, ds)
    prime = 0xffffffff00000001
    assert layout.integer_bound(prime) == 13 << 60 < prime
    assert layout.degree_bounds() == (61, 61485)
    stronger = Powers(4, [Demand(0, 4, 2), Demand(0, 3, 1), Demand(0, 2, 2), Demand(3, 4, 1)])
    assert stronger.plan.installed[0, 4] == 0 and stronger.requirements[0, 3] == 2
    binary_modulus = (1 << 64) | 0x1b
    configurations = [
        PrimePowers(layout, 251, 2),
        PrimePowers(layout, prime, 2, certificate='integer'),
        BinaryPowers(layout, binary_modulus),
    ]
    results = {}
    for c in configurations:
        count = exercise(c, 5)
        values = [37 + j for j in range(16)]
        payload = c.encode(values)
        if isinstance(c, PrimePowers):
            coefficients = [tuple(pow(c.point, spec.weight * j, c.prime)
                                  for j in range(spec.hi - spec.lo)) for spec in layout.rows]
            reference = Codec(layout.plan, c.prime, coefficients)
            assert reference.encode(values) == payload
        else:
            expected = []
            for spec in layout.rows:
                z = 0
                for col in range(spec.lo, spec.hi):
                    z ^= c.field.mul(values[col], c.field.power(2, spec.weight * (col - spec.lo)))
                expected.append(z)
            assert payload == b''.join(x.to_bytes(8, 'big') for x in expected)
            for x in [1, 2, 0x123467891234567, (1 << 64) - 1]:
                assert c.field.inverse(x) == c.field.inv(x)
            rejected(c.field.inverse, 0)
        results[c.certificate] = dict(queries=count, bytes=len(payload))
    rejected(PrimePowers, layout, 251, 1)
    rejected(PrimePowers, layout, 251, 2, certificate='integer')
    rejected(BinaryPowers, layout, 0x11b)
    rejected(BinaryPowers, layout, (1 << 64) | 1)
    with patch('secrets.randbelow', return_value=0):
        c = PrimePowers.sample(layout, prime)
        assert c.point == 1 and c.failure_probability == Fraction(61485, prime - 1)
    # The probabilistic draw can be bad, while a verified matrix rejects it.
    rejected(PrimePowers, layout, prime, c.point)
    mixed = Powers(7, [Demand(0, 7, 1, 1), Demand(0, 4, 1), Demand(4, 7, 0, 1)])
    results['mixed_extension'] = exercise(BinaryPowers(mixed, binary_modulus), 5)
    return results


if __name__ == '__main__':
    import json
    print(json.dumps(dict(minors=check_minors(), codes=check_codes()), sort_keys=True))
