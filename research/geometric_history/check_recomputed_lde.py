"""Independent full-product interpolation checks; no cryptographic benchmark."""

import json
from random import Random

from .binary_field import BinaryField
from .recomputed_lde import AdditiveBasis, CosetExtension


def product(field, values):
    out = 1
    for value in values:
        out = field.mul(out, value)
    return out


class LagrangeReference:
    def __init__(self, field, points, values):
        self.field, self.points, self.values = field, tuple(points), tuple(values)
        assert len(set(points)) == len(points) == len(values)
        denominators = [product(field, (a ^ b for b in points if a != b)) for a in points]
        self.scaled = [field.mul(y, x) for y, x in zip(values, field.inverses(denominators))]

    def evaluate(self, x):
        if x in self.points:
            return self.values[self.points.index(x)]
        differences = [x ^ a for a in self.points]
        numerator = product(self.field, differences)
        result = 0
        for scaled, inverse in zip(self.scaled, self.field.inverses(differences)):
            result ^= self.field.mul(scaled, inverse)
        return self.field.mul(numerator, result)


def rejected(action):
    try:
        action()
    except ValueError:
        return 1
    raise AssertionError('malformed input accepted')


def main():
    field, rng = BinaryField(), Random(202611142)
    counts = dict(layouts=0, buffers=0, values=0, reset_passes=0, fft_values=0,
                  malformed_rejections=0, on_domain=0, off_domain=0)
    bases = [tuple(1 << i for i in range(9)),
             tuple((1 << i) ^ rng.randrange(1 << i) for i in range(9))]
    for vectors in bases:
        basis = AdditiveBasis(field, vectors)
        for k in range(0, 6):
            for source_shift, output_shift in ((0, 1 << 11), (37, 1 << 12), (37, 37)):
                ell = k + 1
                source = tuple(rng.randrange(field.size) for _ in range(1 << k))
                points = tuple(basis.point(i, source_shift) for i in range(len(source)))
                reference = LagrangeReference(field, points, source)
                expected = tuple(reference.evaluate(basis.point(i, output_shift)) for i in range(1 << ell))
                counts['layouts'] += 1
                counts['on_domain' if output_shift == source_shift else 'off_domain'] += 1
                # Separately check both small FFT directions against the dense oracle.
                coefficients = basis.transform(source, k, source_shift, inverse=True)
                shifted = basis.transform(coefficients, k, output_shift)
                assert shifted == list(expected[:1 << k])
                assert basis.transform(coefficients, k, source_shift) == list(source)
                counts['fft_values'] += 2 << k
                for b in range(k + 1):
                    extension = CosetExtension(basis, k, ell, b, source_shift, output_shift)
                    calls = []

                    def factory():
                        calls.append(len(source))
                        return iter(source)

                    stats = {}
                    actual = tuple(extension.values(factory, stats))
                    assert actual == expected, (vectors, k, b, source_shift, output_shift)
                    passes = 1 << (ell - b)
                    assert len(calls) == stats['passes'] == stats['output_blocks'] == passes
                    assert stats['source_values'] == passes * len(source)
                    assert stats['inverse_blocks'] == passes * (len(source) >> b)
                    assert stats['output_values'] == len(expected)
                    counts['buffers'] += 1
                    counts['values'] += len(actual)
                    counts['reset_passes'] += passes
    basis = AdditiveBasis(field, bases[1])
    extension = CosetExtension(basis, 3, 4, 2, 37, 4096)
    for bad in ([0] * 7, [0] * 9, [0] * 7 + [True], [0] * 7 + [field.size]):
        counts['malformed_rejections'] += rejected(lambda: tuple(extension.values(lambda: iter(bad))))
    counts['malformed_rejections'] += rejected(lambda: AdditiveBasis(field, (1, 2, 3)))
    counts['malformed_rejections'] += rejected(lambda: CosetExtension(basis, 2, 3, 3))
    counts['malformed_rejections'] += rejected(lambda: basis.transform([0, 0, 0], 2))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
