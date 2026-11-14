"""Product-error counts, fixed matrices, and two-phase/rowcheck integration."""

from collections import Counter
from itertools import product
import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, rejected
from .check_recomputed_lincheck import interpolate as reference_interpolate
from .phased_assignment import SplitAssignment, encode_half, poly_add, poly_mul
from .phased_permutation import Constraint, Obligation, ProductCircuit, fingerprint


def fixture(field, left, right, width, deterministic=False):
    values, refs = [1], []
    for rows in (left, right):
        side = []
        for row in rows:
            side.append(tuple(range(len(values), len(values) + width)))
            values.extend(row)
        refs.append(tuple(side))
    original = ()
    if deterministic:
        values.append(field.mul(values[1], values[2]))
        original = (Constraint(((1, 1),), ((2, 1),), ((len(values) - 1, 1),)),)
    circuit = ProductCircuit(field, len(values), (Obligation(width, *refs),), original)
    return circuit, tuple(values)


def matrix_values(circuit, assignment):
    results = []
    for matrix in circuit.matrices:
        values = [0] * circuit.size
        for row, wire, coefficient in matrix:
            values[row] ^= circuit.field.mul(assignment[wire], coefficient)
        results.append(tuple(values))
    return tuple(results)


def rowcheck_remainder(circuit, assignment):
    field, points = circuit.field, tuple(range(circuit.size))
    a, b, c = (reference_interpolate(field, points, values)
               for values in matrix_values(circuit, assignment))
    numerator = list(poly_add(poly_mul(field, a, b), c))
    vanishing = (1,)
    for x in points:
        vanishing = poly_mul(field, vanishing, (x, 1))
    quotient = [0] * max(0, len(numerator) - circuit.size)
    for i in range(len(numerator) - 1, circuit.size - 1, -1):
        coefficient = numerator[i]
        quotient[i - circuit.size] = coefficient
        for j, value in enumerate(vanishing):
            numerator[i - circuit.size + j] ^= field.mul(coefficient, value)
    return tuple(numerator[:circuit.size]), tuple(quotient)


def main():
    counts = dict(exhaustive_pairs=0, challenge_checks=0, unequal_error_bounds=0,
                  false_product_acceptances=0, honest_large_assignments=0,
                  zero_factor_assignments=0, checked_sparse_entries=0,
                  auxiliary_mutations_rejected=0, public_mutations_rejected=0,
                  deterministic_failures_rejected=0, adaptive_false_tables=0,
                  phase_integrations=0, integrated_evaluations=0,
                  rowcheck_rejections=0, multi_obligation_assignments=0,
                  malformed_rejections=0)
    field = BinaryField(0b111)
    cases = []
    for n in (0, 1, 2):
        arrays = tuple(tuple((x,) for x in row) for row in product(range(field.size), repeat=n))
        cases.extend((left, right, 1) for left in arrays for right in arrays)
    tuples2 = tuple(product(range(field.size), repeat=2))
    cases.extend(((left,), (right,), 2) for left in tuples2 for right in tuples2)
    cases.extend((left, right, 2) for left, right in (
        (((0, 0), (1, 2)), ((0, 1), (1, 2))),
        (((1, 1), (1, 1)), ((2, 2), (2, 2))),
        (((0, 2), (3, 1)), ((3, 1), (0, 2))),
    ))
    for left, right, width in cases:
        circuit, early = fixture(field, left, right, width)
        matrices = circuit.matrices
        accepted = 0
        for challenge in product(range(field.size), repeat=width + 1):
            alpha, gamma = challenge[:-1], challenge[-1]
            rho = ((alpha, gamma),)
            values = circuit.witness(early, rho)
            expected = fingerprint(field, left, alpha, gamma) == fingerprint(field, right, alpha, gamma)
            assert circuit.accepts(values, rho) == expected
            assert circuit.matrices == matrices
            accepted += int(expected)
            counts['challenge_checks'] += 1
        counts['exhaustive_pairs'] += 1
        if Counter(left) == Counter(right):
            assert accepted == field.size ** (width + 1)
        else:
            assert accepted <= len(left) * field.size ** width
            counts['unequal_error_bounds'] += 1
            counts['false_product_acceptances'] += accepted
    # This deliberately chooses the early tables AFTER the public challenge.
    for alpha in product(range(field.size), repeat=2):
        difference = (alpha[1], alpha[0]) if any(alpha) else (1, 0)
        assert difference != (0, 0)
        for gamma in range(field.size):
            circuit, early = fixture(field, ((0, 0),), (difference,), 2)
            rho = ((alpha, gamma),)
            assert circuit.accepts(circuit.witness(early, rho), rho)
            counts['adaptive_false_tables'] += 1
    # A failed deterministic trace cannot be repaired by a favorable product.
    circuit, early = fixture(field, ((1, 2),), ((1, 2),), 2, deterministic=True)
    wrong = early[:-1] + (early[-1] ^ 1,)
    for challenge in product(range(field.size), repeat=3):
        rho = ((challenge[:-1], challenge[-1]),)
        assert not circuit.accepts(circuit.witness(wrong, rho), rho)
        counts['deterministic_failures_rejected'] += 1

    field, rng = BinaryField(), Random(2026111412)
    for n in (1, 2, 3, 8, 16):
        for width in (1, 2, 5):
            left = tuple(tuple(rng.randrange(7) for _ in range(width)) for _ in range(n))
            right = list(left); rng.shuffle(right); right = tuple(right)
            circuit, early = fixture(field, left, right, width)
            assert len(circuit.constraints) == 2 * n * (width + 1) + 1
            assert circuit.auxiliary_count == 2 * n * (width + 1)
            assert sum(map(len, circuit.matrices)) == 8 * n * width + 6 * n + 3
            for matrix in circuit.matrices:
                assert len({(r, c) for r, c, _ in matrix}) == len(matrix)
            counts['checked_sparse_entries'] += sum(map(len, circuit.matrices))
            for iteration in range(6):
                alpha = tuple(rng.randrange(field.size) for _ in range(width))
                gamma = rng.randrange(field.size)
                if iteration == 0:
                    gamma = 0
                    for a, x in zip(alpha, left[0]):
                        gamma ^= field.mul(a, x)
                rho = ((alpha, gamma),)
                values = circuit.witness(early, rho)
                assert circuit.accepts(values, rho)
                a, b, c = matrix_values(circuit, values)
                assert all(field.mul(x, y) == z for x, y, z in zip(a, b, c))
                counts['honest_large_assignments'] += 1
                if iteration == 0:
                    assert fingerprint(field, left, alpha, gamma) == 0
                    counts['zero_factor_assignments'] += 1
                    first = circuit.half + circuit.public_late
                    for position in range(first, first + circuit.auxiliary_count):
                        changed = list(values); changed[position] ^= 1
                        assert not circuit.accepts(tuple(changed), rho)
                        counts['auxiliary_mutations_rejected'] += 1
                    for position in circuit.public_inputs(rho):
                        changed = list(values); changed[position] ^= 1
                        assert not circuit.accepts(tuple(changed), rho)
                        counts['public_mutations_rejected'] += 1
                    assert not circuit.accepts(values, ((alpha, gamma ^ 1),))
                    counts['public_mutations_rejected'] += 1

    # One early assignment supplies two independent correspondence obligations.
    obligations = (Obligation(1, ((1,), (2,)), ((2,), (1,))),
                   Obligation(2, ((1, 2), (3, 4)), ((3, 4), (1, 2))))
    circuit = ProductCircuit(field, 5, obligations)
    for _ in range(12):
        rho = (((rng.randrange(field.size),), rng.randrange(field.size)),
               ((rng.randrange(field.size), rng.randrange(field.size)), rng.randrange(field.size)))
        values = circuit.witness((1, 2, 3, 4, 5), rho)
        assert circuit.accepts(values, rho)
        counts['multi_obligation_assignments'] += 1

    # Actual virtual assignments and Fractal rowcheck numerators, with no LDT.
    field = BinaryField(0x11B)
    for left, right, width in (
        (((2,), (7,)), ((7,), (2,)), 1),
        (((2, 3), (7, 1)), ((7, 1), (2, 3)), 2),
        (((4, 4), (4, 4)), ((4, 4), (4, 4)), 2),
    ):
        circuit, early = fixture(field, left, right, width, deterministic=True)
        rho = ((tuple(range(1, width + 1)), 9),)
        values = circuit.witness(early, rho, ((1, early[1]),))
        public = circuit.public_inputs(rho, ((1, early[1]),))
        h = circuit.half
        p0 = tuple((i, x) for i, x in sorted(public.items()) if i < h)
        p1 = tuple((i - h, x) for i, x in sorted(public.items()) if i >= h)
        first = encode_half(field, h, 0, p0, values[:h])
        second = encode_half(field, h, h, p1, values[h:])
        combined = SplitAssignment(field, first, second)
        independent = LagrangeReference(field, tuple(range(circuit.size)), values)
        for point in tuple(range(circuit.size)) + tuple(range(192, 224)):
            assert combined.evaluate(point) == independent.evaluate(point)
            counts['integrated_evaluations'] += 1
        assert circuit.accepts(values, rho, ((1, early[1]),))
        remainder, quotient = rowcheck_remainder(circuit, values)
        assert not any(remainder) and len(quotient) <= circuit.size - 1
        changed = list(values); changed[circuit.products[0][0][0][3]] ^= 1
        remainder, _ = rowcheck_remainder(circuit, tuple(changed))
        assert any(remainder)
        counts['rowcheck_rejections'] += 1
        # The other phase remains pinned even if the late assignment is corrupt.
        later = SplitAssignment(field, first, encode_half(field, h, h, p1, tuple(changed[h:])))
        assert all(later.evaluate(i) == values[i] for i in range(h))
        counts['phase_integrations'] += 1

    for action in (
        lambda: ProductCircuit(field, 0, ()),
        lambda: ProductCircuit(field, True, ()),
        lambda: ProductCircuit(field, 2, (Obligation(0, (), ()),)),
        lambda: ProductCircuit(field, 2, (Obligation(1, ((1,),), ()),)),
        lambda: ProductCircuit(field, 2, (Obligation(1, ((2,),), ((1,),)),)),
        lambda: ProductCircuit(field, 2, (Obligation(1, ((True,),), ((1,),)),)),
        lambda: ProductCircuit(field, 2, (), (Constraint(((2, 1),), (), ()),)),
        lambda: circuit.public_inputs((((True,) * width, 0),)),
        lambda: circuit.public_inputs((((0,) * width, field.size),)),
        lambda: circuit.public_inputs((), ()),
        lambda: circuit.public_inputs(rho, ((0, 0),)),
        lambda: circuit.public_inputs(rho, ((1, 1), (1, 1))),
        lambda: circuit.public_inputs(rho, ((2, 1), (1, 1))),
        lambda: circuit.witness((0,) + early[1:], rho),
        lambda: fingerprint(field, ((1,),), (1, 2), 0),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
