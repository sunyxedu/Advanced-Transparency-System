"""Unmasked Fractal lincheck oracle generators on equal-size additive H,K.

Exact-arithmetic research component. Public matrix and native witness streams
remain caller obligations. This has no commitment or cryptographic verifier.
"""

from .counted_history import require
from .recomputed_lde import CosetExtension


def power(field, value, exponent):
    out = 1
    while exponent:
        if exponent & 1:
            out = field.mul(out, value)
        value = field.mul(value, value)
        exponent >>= 1
    return out


class LincheckStreams:
    def __init__(self, basis, source_log, output_log, buffer_log, output_shift,
                 matrix, z, mz, alpha, beta):
        self.basis, self.field = basis, basis.field
        self.extension = CosetExtension(basis, source_log, output_log, buffer_log,
                                        output_shift=output_shift)
        self.k, self.size, self.buffer = source_log, 1 << source_log, 1 << buffer_log
        self.matrix, self.z, self.mz = matrix, z, mz
        self.alpha, self.beta = alpha, beta
        require(all(type(x) is int and 0 <= x < self.field.size for x in (alpha, beta)),
                'lincheck challenges')
        self.sa, self.sb = basis.vanish(source_log, alpha), basis.vanish(source_log, beta)
        require(self.sa != 0 and self.sb != 0, 'challenge inside H')
        require(basis.vanish(output_log, output_shift) != 0, 'L must be disjoint from H')
        self.inverse_derivative = self.field.inv(basis.polynomials[source_log][0])
        self.stats = dict(matrix_passes=0, matrix_entries=0, native_values=0)

    def entries(self):
        missing, stream = object(), iter(self.matrix())
        self.stats['matrix_passes'] += 1
        for _ in range(self.size):
            entry = next(stream, missing)
            require(type(entry) is tuple and len(entry) == 3, 'sparse entry')
            row, column, value = entry
            require(type(row) is int and type(column) is int and 0 <= row < self.size
                    and 0 <= column < self.size and type(value) is int
                    and 0 <= value < self.field.size, 'sparse entry range')
            self.stats['matrix_entries'] += 1
            yield row, column, value
        require(next(stream, missing) is missing, 'extra sparse entry')

    def native(self, source):
        missing, stream = object(), iter(source())
        for _ in range(self.size):
            value = next(stream, missing)
            require(type(value) is int and 0 <= value < self.field.size, 'native stream value')
            self.stats['native_values'] += 1
            yield value
        require(next(stream, missing) is missing, 'extra native value')

    def u(self, x, challenge):
        numerator = self.basis.vanish(self.k, x) ^ self.basis.vanish(self.k, challenge)
        if x == challenge:
            return self.basis.polynomials[self.k][0]
        return self.field.mul(numerator, self.field.inv(x ^ challenge))

    def t_native(self):
        """Column-blocked r_alpha * M; no full output scatter array."""
        for start in range(0, self.size, self.buffer):
            values = [0] * self.buffer
            for row, column, coefficient in self.entries():
                if coefficient and start <= column < start + self.buffer:
                    weight = self.field.mul(self.sa,
                                            self.field.inv(self.basis.point(row) ^ self.alpha))
                    values[column - start] ^= self.field.mul(weight, coefficient)
            yield from values

    def first_native(self):
        # Exact native products, before any LDE or virtual-oracle evaluation.
        for i, (t, z, mz) in enumerate(zip(self.t_native(), self.native(self.z), self.native(self.mz),
                                          strict=True)):
            yield self.field.mul(self.u(self.basis.point(i), self.alpha), mz) ^ self.field.mul(t, z)

    def second_native(self):
        scale = self.field.mul(self.field.mul(self.sa, self.sb), self.inverse_derivative)
        for row, column, coefficient in self.entries():
            denominator = self.field.mul(self.alpha ^ self.basis.point(row),
                                         self.beta ^ self.basis.point(column))
            yield self.field.mul(self.field.mul(scale, coefficient), self.field.inv(denominator))

    def gamma(self):
        out = 0
        for value in self.second_native():
            out ^= value
        return out

    def index_native(self, component):
        require(component in (0, 1, 2), 'index component')
        for row, column, coefficient in self.entries():
            yield (self.basis.point(column), self.basis.point(row),
                   self.field.mul(coefficient, self.inverse_derivative))[component]

    def oracle(self, name, stats=None):
        if name == 'z':
            source = lambda: self.native(self.z)
        elif name == 'mz':
            source = lambda: self.native(self.mz)
        elif name == 't':
            source = self.t_native
        elif name == 'g1':
            source = self.first_native
        elif name == 'g2':
            source = self.second_native
        elif name in ('row', 'col', 'val'):
            source = lambda: self.index_native(('row', 'col', 'val').index(name))
        else:
            raise ValueError('oracle name')
        correction = self.field.mul(self.gamma(), self.inverse_derivative) if name == 'g2' else 0
        for i, value in enumerate(self.extension.values(source, stats)):
            if correction:
                x = self.basis.point(i, self.extension.output_shift)
                value ^= self.field.mul(correction, power(self.field, x, self.size - 1))
            yield value


def fold_cascade(field, vectors, shift, source, challenges):
    """Restreamable ordinary additive FRI folds; no Merkle/Fiat-Shamir layer.

    Each fixed round uses a consecutive pair, one pending value, and its
    public quotient basis. The caller fixes challenges before starting a pass.
    """
    vectors = tuple(vectors)
    require(len(challenges) <= len(vectors), 'too many folds')
    stream = iter(source())

    def one_round(parent, old_vectors, old_shift, challenge):
        e = old_vectors[0]
        inverse = field.inv(e)
        missing = object()
        for pair in range(1 << (len(old_vectors) - 1)):
            left, right = next(parent, missing), next(parent, missing)
            require(all(type(x) is int and 0 <= x < field.size for x in (left, right)),
                    'fold input')
            x = old_shift
            for j, vector in enumerate(old_vectors[1:]):
                if pair >> j & 1:
                    x ^= vector
            yield left ^ field.mul(field.mul(x ^ challenge, inverse), left ^ right)
        require(next(parent, missing) is missing, 'extra fold input')

    for challenge in challenges:
        require(type(challenge) is int and 0 <= challenge < field.size, 'fold challenge')
        e = vectors[0]
        stream = one_round(stream, vectors, shift, challenge)
        vectors = tuple(field.mul(x, x ^ e) for x in vectors[1:])
        shift = field.mul(shift, shift ^ e)
    return stream, vectors, shift
