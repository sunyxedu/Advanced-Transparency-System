"""Dense polynomial checks of regenerated Fractal algebra and additive folds."""

import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, product, rejected
from .deterministic_routing import configure
from .recomputed_lde import AdditiveBasis
from .recomputed_lincheck import LincheckStreams, fold_cascade, power
from .routing_circuit import build_circuit


def evaluate(field, coefficients, x):
    value = 0
    for coefficient in reversed(coefficients):
        value = field.mul(value, x) ^ coefficient
    return value


def interpolate(field, points, values):
    """Full monomial Lagrange interpolation, independent of all FFT routines."""
    vanishing = [1]
    for a in points:
        new = [0] * (len(vanishing) + 1)
        for i, value in enumerate(vanishing):
            new[i] ^= field.mul(a, value)
            new[i + 1] ^= value
        vanishing = new
    result = [0] * len(points)
    for a, y in zip(points, values):
        quotient = [0] * len(points)
        quotient[-1] = vanishing[-1]
        for i in range(len(points) - 2, -1, -1):
            quotient[i] = vanishing[i + 1] ^ field.mul(a, quotient[i + 1])
        assert vanishing[0] == field.mul(a, quotient[0])
        scale = field.mul(y, field.inv(evaluate(field, quotient, a)))
        for i, coefficient in enumerate(quotient):
            result[i] ^= field.mul(scale, coefficient)
    return result


def degree(coefficients):
    return max((i for i, a in enumerate(coefficients) if a), default=-1)


def polynomial_fold(field, coefficients, e, challenge):
    """Repeated Euclidean division by X^2+e*X, no pair-evaluation formula."""
    work, even, odd = list(coefficients), [], []
    while work:
        quotient = [0] * max(0, len(work) - 2)
        for i in range(len(work) - 1, 1, -1):
            quotient[i - 2] = work[i]
            work[i - 1] ^= field.mul(e, work[i])
            work[i] = 0
        even.append(work[0])
        odd.append(work[1] if len(work) > 1 else 0)
        work = quotient
    return [a ^ field.mul(challenge, b) for a, b in zip(even, odd)]


def main():
    field, rng = BinaryField(), Random(202611143)
    basis = AdditiveBasis(field, tuple(1 << i for i in range(13)))
    counts = dict(fixtures=0, oracle_values=0, native_values=0, degree_checks=0,
                  changed_challenges=0, invalid_relation_degree_rejections=0,
                  folded_values=0, malformed_rejections=0, matrix_passes=0)
    for lanes, matrix_number in ((2, 0), (2, 1), (2, 2), (4, 0)):
        circuit = build_circuit(lanes, 1)
        permutation = list(range(lanes)); rng.shuffle(permutation)
        z, public = circuit.witness(tuple((rng.randrange(2),) for _ in range(lanes)),
                                    configure(permutation))
        assert circuit.accepts(field, z, public)
        matrix = circuit.expand()[matrix_number]
        size, k = len(z), len(z).bit_length() - 1
        entries = tuple(matrix[i] for i in range(size))
        mz = [0] * size
        for row, col, a in entries:
            mz[row] ^= field.mul(a, z[col])
        alpha, beta, shift = 1 << 12, (1 << 12) ^ 73, 1 << 11
        ell, buffer_log = k + 2, max(0, k - 2)
        engine = LincheckStreams(basis, k, ell, buffer_log, shift,
                                 lambda: iter(entries), lambda: iter(z), lambda: iter(mz), alpha, beta)
        points = tuple(range(size))
        output_points = tuple(shift ^ i for i in range(1 << ell))
        derivative = product(field, range(1, size))
        s_alpha = product(field, (alpha ^ x for x in points))
        s_beta = product(field, (beta ^ x for x in points))
        t = [0] * size
        for row, col, a in entries:
            t[col] ^= field.mul(field.mul(s_alpha, field.inv(alpha ^ row)), a)
        first = [field.mul(field.mul(s_alpha, field.inv(alpha ^ i)), mz[i]) ^ field.mul(t[i], z[i])
                 for i in points]
        assert not sum(first) or degree(interpolate(field, points, first)) < size - 1
        gamma = LagrangeReference(field, points, t).evaluate(beta)
        second = [field.mul(field.mul(field.mul(s_alpha, s_beta), a),
                            field.inv(field.mul(derivative, field.mul(beta ^ col, alpha ^ row))))
                  for row, col, a in entries]
        assert tuple(engine.t_native()) == tuple(t)
        assert tuple(engine.first_native()) == tuple(first)
        assert tuple(engine.second_native()) == tuple(second)
        assert engine.gamma() == gamma
        counts['native_values'] += 3 * size
        tables = dict(z=z, mz=mz, t=t, g1=first, g2=second,
                      row=[col for row, col, a in entries], col=[row for row, col, a in entries],
                      val=[field.mul(a, field.inv(derivative)) for row, col, a in entries])
        oracles = {}
        for name, table in tables.items():
            ref = LagrangeReference(field, points, table)
            expected = [ref.evaluate(x) for x in output_points]
            if name == 'g2':
                factor = field.mul(gamma, field.inv(derivative))
                expected = [a ^ field.mul(factor, power(field, x, size - 1))
                            for a, x in zip(expected, output_points)]
            stats = {}
            oracles[name] = tuple(engine.oracle(name, stats))
            assert oracles[name] == tuple(expected), (lanes, matrix_number, name)
            assert stats['passes'] == (1 << ell) >> buffer_log
            counts['oracle_values'] += len(expected)
        for name in ('g1', 'g2'):
            assert degree(interpolate(field, output_points, oracles[name])) <= size - 2
            counts['degree_checks'] += 1
        # Check actual virtual quotient degrees, including the weighted transpose.
        h, evalues = [], []
        for i, x in enumerate(output_points):
            sh = product(field, (x ^ a for a in points))
            u = field.mul(sh ^ s_alpha, field.inv(x ^ alpha))
            h.append(field.mul(field.mul(u, oracles['mz'][i]) ^
                               field.mul(oracles['t'][i], oracles['z'][i]) ^ oracles['g1'][i], field.inv(sh)))
            sigma = oracles['g2'][i] ^ field.mul(field.mul(gamma, field.inv(derivative)),
                                                power(field, x, size - 1))
            denominator = field.mul(beta ^ oracles['row'][i], alpha ^ oracles['col'][i])
            evalues.append(field.mul(field.mul(sigma, denominator) ^
                                      field.mul(field.mul(s_alpha, s_beta), oracles['val'][i]), field.inv(sh)))
        assert degree(interpolate(field, output_points, h)) <= size - 2
        assert degree(interpolate(field, output_points, evalues)) <= 2 * size - 3
        counts['degree_checks'] += 2
        changed = LincheckStreams(basis, k, ell, buffer_log, shift, lambda: iter(entries),
                                   lambda: iter(z), lambda: iter(mz), alpha ^ 17, beta)
        if any(a for row, col, a in entries):
            assert tuple(changed.t_native()) != tuple(t)
            counts['changed_challenges'] += 1
        bad_mz = list(mz); bad_mz[0] ^= 1
        bad = LincheckStreams(basis, k, ell, buffer_log, shift, lambda: iter(entries),
                              lambda: iter(z), lambda: iter(bad_mz), alpha, beta)
        assert degree(interpolate(field, points, tuple(bad.first_native()))) == size - 1
        counts['invalid_relation_degree_rejections'] += 1
        # Independent monomial division checks all cumulative fold challenges.
        original = interpolate(field, points, t)
        challenges = [rng.randrange(field.size) for _ in range(ell)]
        coefficients, vectors, offset = original, basis.vectors[:ell], shift
        for depth in range(1, ell + 1):
            coefficients = polynomial_fold(field, coefficients, vectors[0], challenges[depth - 1])
            old_e = vectors[0]
            vectors = tuple(field.mul(v, v ^ old_e) for v in vectors[1:])
            offset = field.mul(offset, offset ^ old_e)
            stream, actual_vectors, actual_shift = fold_cascade(field, basis.vectors[:ell], shift,
                                                               lambda: iter(oracles['t']), challenges[:depth])
            assert actual_vectors == vectors and actual_shift == offset
            expected = []
            for i in range(1 << len(vectors)):
                x = offset
                for j, v in enumerate(vectors):
                    if i >> j & 1: x ^= v
                expected.append(evaluate(field, coefficients, x))
            assert tuple(stream) == tuple(expected)
            counts['folded_values'] += len(expected)
        counts['matrix_passes'] += engine.stats['matrix_passes']
        counts['fixtures'] += 1
    counts['malformed_rejections'] += rejected(lambda: tuple(fold_cascade(field, (1, 2), 0,
                                                                         lambda: iter([0] * 3), (5,))[0]))
    counts['malformed_rejections'] += rejected(lambda: tuple(fold_cascade(field, (1, 2), 0,
                                                                         lambda: iter([0] * 5), (5,))[0]))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
