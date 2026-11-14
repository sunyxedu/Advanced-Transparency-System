"""Exact additive-coset extension from a resettable source, for diagnostics.

This reschedules ordinary interpolation. It is not a SNARK, a new code, or a
total-space claim about the supplied source. The consumer must release blocks.
"""

from .counted_history import require
from .routing_index import extend, linearized_value


class AdditiveBasis:
    def __init__(self, field, vectors):
        self.field, self.vectors = field, tuple(vectors)
        require(len(self.vectors) <= field.bits, 'basis dimension')
        self.polynomials, self.deltas = [(1,)], []
        for vector in self.vectors:
            require(type(vector) is int and 0 < vector < field.size, 'basis vector')
            coefficients, delta = extend(field, self.polynomials[-1], vector)
            self.polynomials.append(coefficients)
            self.deltas.append(delta)
        self.inverse_deltas = field.inverses(self.deltas)

    def point(self, index, shift=0):
        require(type(index) is int and 0 <= index < 1 << len(self.vectors), 'basis index')
        require(type(shift) is int and 0 <= shift < self.field.size, 'affine shift')
        for i, vector in enumerate(self.vectors):
            if index >> i & 1:
                shift ^= vector
        return shift

    def vanish(self, dimension, point):
        return linearized_value(self.field, self.polynomials[dimension], point)

    def transform(self, values, dimension, shift=0, inverse=False):
        """Unnormalized subspace-basis FFT or inverse on shift + V_dimension."""
        require(type(dimension) is int and 0 <= dimension <= len(self.vectors), 'FFT dimension')
        require(type(shift) is int and 0 <= shift < self.field.size, 'FFT shift')
        data = list(values)
        require(len(data) == 1 << dimension and all(type(x) is int and
                0 <= x < self.field.size for x in data), 'FFT input')
        field = self.field

        def walk(start, level, offset):
            if level == 0:
                return
            half = 1 << (level - 1)
            alpha = self.vanish(level - 1, offset)
            if inverse:
                walk(start, level - 1, offset)
                walk(start + half, level - 1, offset ^ self.vectors[level - 1])
            for i in range(start, start + half):
                left, right = data[i], data[i + half]
                if inverse:
                    high = field.mul(left ^ right, self.inverse_deltas[level - 1])
                    data[i], data[i + half] = left ^ field.mul(alpha, high), high
                else:
                    low = left ^ field.mul(alpha, right)
                    data[i], data[i + half] = low, low ^ field.mul(self.deltas[level - 1], right)
            if not inverse:
                walk(start, level - 1, offset)
                walk(start + half, level - 1, offset ^ self.vectors[level - 1])

        walk(0, dimension, shift)
        return data


class CosetExtension:
    def __init__(self, basis, source_log, output_log, buffer_log,
                 source_shift=0, output_shift=0):
        require(all(type(x) is int for x in (source_log, output_log, buffer_log))
                and 0 <= buffer_log <= source_log <= output_log <= len(basis.vectors),
                'extension dimensions')
        require(all(type(x) is int and 0 <= x < basis.field.size
                    for x in (source_shift, output_shift)), 'extension shift')
        self.basis, self.field = basis, basis.field
        self.source_log, self.output_log, self.buffer_log = source_log, output_log, buffer_log
        self.source_shift, self.output_shift = source_shift, output_shift
        self.size, self.output_size, self.buffer = 1 << source_log, 1 << output_log, 1 << buffer_log
        self.rows = self.size // self.buffer
        self.source_offsets = tuple(basis.point(i << buffer_log, source_shift) for i in range(self.rows))
        self.quotient_points = tuple(basis.vanish(buffer_log, a) for a in self.source_offsets)
        coefficients = (1,)
        for i in range(buffer_log, source_log):
            coefficients, _ = extend(self.field, coefficients,
                                     basis.vanish(buffer_log, basis.vectors[i]))
        self.quotient_polynomial = coefficients
        self.inverse_derivative = self.field.inv(coefficients[0])
        self.quotient_shift = basis.vanish(buffer_log, source_shift)

    def weights(self, offset):
        point = self.basis.vanish(self.buffer_log, offset)
        if point in self.quotient_points:
            return [int(point == x) for x in self.quotient_points]
        numerator = linearized_value(self.field, self.quotient_polynomial,
                                     point ^ self.quotient_shift)
        scale = self.field.mul(numerator, self.inverse_derivative)
        return [self.field.mul(scale, x) for x in
                self.field.inverses([point ^ a for a in self.quotient_points])]

    def blocks(self, source, stats=None):
        """source() must return the same exact-length stream on every call.

        Emits consecutive tuples of B evaluations. Live transform arrays use
        O(B + N/B + log^2 M) field cells, PLUS source state and held outputs.
        Counters describe passes/arithmetic structure, not measured RSS.
        """
        if stats is None:
            stats = {}
        for name in ('passes', 'source_values', 'inverse_blocks', 'output_blocks', 'output_values'):
            stats.setdefault(name, 0)
        missing = object()
        for output_row in range(self.output_size // self.buffer):
            offset = self.basis.point(output_row << self.buffer_log, self.output_shift)
            weights = self.weights(offset)
            accumulator = [0] * self.buffer
            stream = iter(source())
            stats['passes'] += 1
            for row, source_offset in enumerate(self.source_offsets):
                values = [next(stream, missing) for _ in range(self.buffer)]
                require(all(x is not missing for x in values), 'short source stream')
                coefficients = self.basis.transform(values, self.buffer_log, source_offset, inverse=True)
                stats['source_values'] += self.buffer
                stats['inverse_blocks'] += 1
                for i, value in enumerate(coefficients):
                    accumulator[i] ^= self.field.mul(weights[row], value)
                del values, coefficients
            require(next(stream, missing) is missing, 'long source stream')
            del stream, weights
            result = self.basis.transform(accumulator, self.buffer_log, offset)
            del accumulator
            stats['output_blocks'] += 1
            stats['output_values'] += self.buffer
            yield tuple(result)
            del result

    def values(self, source, stats=None):
        for block in self.blocks(source, stats):
            yield from block
