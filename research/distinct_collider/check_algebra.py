#!/usr/bin/env python3
"""Exhaustive small-field checks of the stated collision/rank identities."""

import argparse
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
from random import Random
import sys

sys.dont_write_bytecode = True
from linear_hash import Field, restricted_rows, solve


def remainder(value, divisor):
    while value.bit_length() >= divisor.bit_length():
        value ^= divisor << (value.bit_length() - divisor.bit_length())
    return value


def product_reference(a, b, polynomial):
    # First form the entire unreduced carryless product, then divide.
    wide = 0
    for bit in range(b.bit_length()):
        if (b >> bit) & 1:
            wide ^= a << bit
    return remainder(wide, polynomial)


def gcd(a, b):
    while b:
        a, b = b, remainder(a, b)
    return a


def irreducible(polynomial):
    degree = polynomial.bit_length() - 1
    x, power = 2, 2
    for i in range(1, degree + 1):
        power = product_reference(power, power, polynomial)
        if i <= degree // 2 and gcd(power ^ x, polynomial) != 1:
            return False
    return power == x


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    counts, cases, fields = Counter(), [], []
    rng = Random(104729)
    for degree, polynomial in [(4, 0x13), (8, 0x11b), (16, 0x1100b)]:
        assert irreducible(polynomial)
        field = Field(degree, polynomial)
        pairs = (product(range(field.size), repeat=2) if degree <= 8 else
                 ((rng.randrange(field.size), rng.randrange(field.size)) for _ in range(4096)))
        for a, b in pairs:
            assert field.multiply(a, b) == product_reference(a, b, polynomial)
            counts['independent_product_checks'] += 1
        fields.append(dict(degree=degree, polynomial=polynomial, irreducibility_checked=True))
    assert not irreducible(0x15)
    field = Field(4, 0x13)
    for bits in range(1, 5):
        expected = (1 << (field.degree - bits)) - 1
        for x in range(field.size):
            for y in range(x):
                count = sum(field.fingerprint(s, x, bits) == field.fingerprint(s, y, bits)
                            for s in range(1, field.size))
                assert count == expected
                counts['exact_pair_collision_counts'] += 1
    profiles = [(4, 1, 1), (4, 1, 2), (4, 1, 3), (3, 2, 1),
                (4, 2, 1), (4, 2, 2), (4, 3, 1), (2, 3, 1)]
    for dimension, lanes, bits in profiles:
        bad = total = 0
        for seeds in product(range(1, field.size), repeat=lanes):
            rows = restricted_rows(field, seeds, dimension, bits)
            # Direct truth table is independent of row reduction.
            fibers = {}
            for key in range(1 << dimension):
                signature = sum(field.fingerprint(s, key, bits) << (i * bits)
                                for i, s in enumerate(seeds))
                fibers.setdefault(signature, set()).add(key)
            rank = len(fibers).bit_length() - 1
            assert len(fibers) == 1 << rank
            bad += rank < lanes * bits
            total += 1
            for target in range(1 << (lanes * bits)):
                rhs = [(target >> i) & 1 for i in range(lanes * bits)]
                affine = solve(rows, rhs, dimension)
                expected = fibers.get(target, set())
                if not expected:
                    assert affine is None
                else:
                    assert affine.rank == rank
                    observed = {affine.solution(i) for i in range(1 << len(affine.basis))}
                    assert observed == expected
                    forbidden = set(sorted(expected)[:-1]) | {field.size + 1}
                    assert affine.outside(forbidden) == max(expected)
                    assert affine.outside(expected) is None
                counts['affine_truth_table_comparisons'] += 1
        bound = Fraction(((1 << (lanes * bits)) - 1) * (1 << (field.degree - dimension)),
                         field.size - 1)
        empirical = Fraction(bad, total)
        assert empirical <= bound
        cases.append(dict(d=dimension, k=lanes, r=bits, seed_tuples=total,
                          deficient=bad, exact_probability=[empirical.numerator, empirical.denominator],
                          union_bound=[bound.numerator, bound.denominator],
                          nonvacuous_bound=bound < 1))
        counts['exhaustive_seed_tuples'] += total
    # Degenerate/inconsistent systems, distinct from rank-full witnesses.
    assert solve([0], [1], 0) is None
    assert solve([], [], 0).solution(0) == 0
    result = dict(counts=dict(counts), fields=fields, rank_cases=cases,
                  finite_seed_spaces_exhausted=True, random_probability_estimate=False,
                  integer_multiply_shift_theorem=False, authenticated_protocol_executed=False,
                  timings=False, sota_improvement=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
