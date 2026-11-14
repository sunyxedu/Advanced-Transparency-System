"""Independent q-adic identities and regenerated-source traversal checks.

No Mie prover, Merkle commitment, Fiat--Shamir compiler, or timings are tested.
"""

import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import rejected
from .check_recomputed_lincheck import evaluate, interpolate, degree
from .recomputed_lde import AdditiveBasis
from .recomputed_lincheck import LincheckStreams
from .streamed_rs_rows import RSRows


def monomial_product(field, roots):
    out = [1]
    for root in roots:
        new = [0] * (len(out) + 1)
        for i, coefficient in enumerate(out):
            new[i] ^= field.mul(root, coefficient)
            new[i + 1] ^= coefficient
        out = new
    return out


def q_adic(field, polynomial, divisor):
    """Repeated dense monomial long division, independent of additive FFTs."""
    assert divisor[-1] == 1
    width, work, digits = len(divisor) - 1, list(polynomial), []
    while work:
        quotient = [0] * max(0, len(work) - width)
        for i in range(len(work) - 1, width - 1, -1):
            coefficient = work[i]
            quotient[i - width] = coefficient
            for j, value in enumerate(divisor):
                work[i - width + j] ^= field.mul(coefficient, value)
        digits.append(work[:width])
        work = quotient
    return digits


def row_coefficients(field, digits, y, width):
    out = [0] * width
    for digit in reversed(digits):
        out = [field.mul(x, y) for x in out]
        for i, value in enumerate(digit):
            out[i] ^= value
    return out


def reference_rows(engine, translated):
    field, basis, b, d = engine.field, engine.basis, engine.width, engine.low
    q = monomial_product(field, (basis.point(i) for i in range(b)))
    digits = q_adic(field, translated, q)
    for index in range(engine.row_count):
        beta = basis.point(index << d)
        y = evaluate(field, q, beta)
        coefficients = row_coefficients(field, digits, y, b)
        # Independently enumerate the source's row domain from its definition.
        extra = basis.vectors[d + 2] if index < 4 else beta
        vectors = basis.vectors[:d + 2] + (extra,)
        points = [0]
        for vector in vectors:
            points += [x ^ vector for x in points]
        values = tuple(evaluate(field, coefficients, x) for x in points)
        yield index, tuple(points), values


def check_fixture(engine, polynomial, counts):
    field, basis, shift, size = engine.field, engine.basis, engine.input_shift, engine.size
    # Independent translation via dense interpolation, with only degree+1 values.
    points = [basis.point(i) for i in range(len(polynomial))]
    translated = interpolate(field, points,
                             [evaluate(field, polynomial, x ^ shift) for x in points])
    source_calls = []

    def source():
        source_calls.append(1)
        return (evaluate(field, polynomial, basis.point(i, shift)) for i in range(size))

    reference = list(reference_rows(engine, translated))
    expected = []
    for index, points, values in reference:
        original = {basis.point((index << engine.low) + i) for i in range(engine.width)}
        expected.extend(value for point, value in zip(points, values) if point not in original)
        for point, value in zip(points, values):
            if point in original:
                assert value == evaluate(field, polynomial, point ^ shift)
                counts['original_positions'] += 1
    stats = {}
    assert tuple(engine.values(source, stats)) == tuple(expected)
    assert len(expected) == stats['proof_values'] == 7 * size
    assert stats['source_values'] == size and stats['input_passes'] == len(source_calls) == 1
    assert stats['augmented_values'] == 8 * size
    assert stats['max_row_values'] == 8 * engine.width
    counts['proof_values'] += len(expected)
    for kind, index in (('row', 0), ('row', 3), ('row', engine.row_count - 1),
                        ('column', 0), ('column', 4 * engine.width - 1)):
        restriction = engine.select(kind, index, source, stats)
        if kind == 'row':
            expected_word = reference[index][2]
        else:
            expected_word = tuple(row[2][index] for row in reference)
        assert restriction.values == expected_word
        rb = AdditiveBasis(field, restriction.vectors)
        domain = [rb.point(i) for i in range(len(expected_word))]
        assert degree(interpolate(field, domain, expected_word)) < restriction.degree_bound
        counts['restrictions'] += 1
        counts['restriction_values'] += len(expected_word)
    assert len(source_calls) == stats['input_passes'] == 6
    assert stats['source_values'] == 6 * size
    counts['input_passes'] += len(source_calls)
    counts['fixtures'] += 1


def main():
    field, rng = BinaryField(), Random(202611144)
    counts = dict(fixtures=0, proof_values=0, original_positions=0, restrictions=0,
                  restriction_values=0, input_passes=0, malformed_rejections=0,
                  noncodeword_columns=0, native_oracles=0, native_resets=0)
    vectors_list = [tuple(1 << i for i in range(12)),
                    tuple((1 << i) ^ rng.randrange(1 << i) for i in range(12))]
    for vectors in vectors_list:
        basis = AdditiveBasis(field, vectors)
        for k in (7, 8, 9):
            for shift in (0, 37, 1 << 13):
                engine = RSRows(basis, k, shift)
                polynomial = [rng.randrange(field.size) for _ in range((1 << k) // 8)]
                check_fixture(engine, polynomial, counts)

    basis, engine = AdditiveBasis(field, vectors_list[0]), None
    engine = RSRows(basis, 7)
    # Extending every coset separately is not a low-degree proof by itself.
    # A single changed input symbol yields a column outside the prescribed code.
    bad = [0] * engine.size
    bad[0] = 1
    column = engine.select('column', 0, lambda: iter(bad))
    cb = AdditiveBasis(field, column.vectors)
    coefficients = interpolate(field, [cb.point(i) for i in range(len(column.values))],
                               column.values)
    assert degree(coefficients) >= column.degree_bound
    counts['noncodeword_columns'] += 1

    for bad_source in ([0] * 127, [0] * 129, [True] + [0] * 127,
                       [field.size] + [0] * 127):
        counts['malformed_rejections'] += rejected(
            lambda: tuple(engine.values(lambda: iter(bad_source))))
    for action in (lambda: RSRows(basis, 6), lambda: RSRows(basis, 13),
                   lambda: RSRows(basis, 7, True),
                   lambda: engine.row_basis(-1),
                   lambda: engine.select('row', engine.row_count, lambda: iter(bad)),
                   lambda: engine.select('column', 4 * engine.width, lambda: iter(bad)),
                   lambda: engine.select('unknown', 0, lambda: iter(bad)),
                   lambda: engine.select('row', 0, lambda: iter([0] * 129))):
        counts['malformed_rejections'] += rejected(action)

    # Genuine existing lincheck sources: each new pass regenerates its oracle
    # from native input and sparse entries; it cannot read the reference table.
    k, shift = 4, 1 << 11
    size = 1 << k
    z = tuple(rng.randrange(field.size) for _ in range(size))
    entries = tuple((i, (i + 3) % size, 1) for i in range(size))
    mz = tuple(z[(i + 3) % size] for i in range(size))
    native = LincheckStreams(basis, k, k + 3, 2, shift, lambda: iter(entries),
                            lambda: iter(z), lambda: iter(mz), 1 << 13, (1 << 13) ^ 73)
    output_engine = RSRows(basis, k + 3, shift)
    for name in ('z', 't', 'g2'):
        # This materialized copy is test-oracle storage, not used by the producer.
        reference_stream = iter(native.oracle(name))
        first = [next(reference_stream) for _ in range(size)]
        translated = interpolate(field, list(range(size)), first)
        del reference_stream, first
        oracle_stats, row_stats, calls = {}, {}, []

        def native_source():
            calls.append(1)
            return native.oracle(name, oracle_stats)

        expected = []
        reference = list(reference_rows(output_engine, translated))
        for index, points, row in reference:
            old = set(range(index * output_engine.width, (index + 1) * output_engine.width))
            expected.extend(value for point, value in zip(points, row) if point not in old)
        assert tuple(output_engine.values(native_source, row_stats)) == tuple(expected)
        column = output_engine.select('column', 5, native_source, row_stats)
        assert column.values == tuple(row[2][5] for row in reference)
        assert row_stats['input_passes'] == len(calls) == 2
        assert oracle_stats['passes'] == 2 * ((1 << (k + 3)) // 4)
        counts['native_resets'] += oracle_stats['passes']
        counts['native_oracles'] += 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
