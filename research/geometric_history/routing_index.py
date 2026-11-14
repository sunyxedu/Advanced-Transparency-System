"""Canonical additive Fractal index for the lane-uniform routing component.

Only local slots and nested cosets are materialized. This does not implement
the Fractal protocol or certify arbitrary server-supplied circuit profiles.
"""

from dataclasses import dataclass

from .counted_history import require


def linearized_value(field, coefficients, x):
    out, power = 0, x
    for a in coefficients:
        out ^= field.mul(a, power)
        power = field.mul(power, power)
    return out


def extend(field, coefficients, basis_vector):
    eta = linearized_value(field, coefficients, basis_vector)
    require(eta != 0, 'dependent subspace basis')
    out = [field.mul(eta, a) for a in coefficients] + [0]
    for i, a in enumerate(coefficients):
        out[i + 1] ^= field.mul(a, a)
    return tuple(out), eta


class NestedSubspaces:
    def __init__(self, field, k, ell):
        require(type(k) is int and type(ell) is int and k >= 1 and ell >= 0
                and k + ell < field.bits, 'subspace dimensions/evaluation room')
        self.field, self.k, self.ell = field, k, ell
        self.eta = [0] * k
        self.derivative = [1] * (k + 1)
        coefficients = (1,)
        for r in range(k - 1, -1, -1):
            coefficients, self.eta[r] = extend(field, coefficients, 1 << r)
            self.derivative[r] = field.mul(self.eta[r], self.derivative[r + 1])
        # Enumerate LOCAL labels only; the full lane domain can be enormous.
        local_images = [linearized_value(field, coefficients, 1 << (k + j))
                        for j in range(ell)]
        self.images = [0]
        for value in local_images:
            self.images += [x ^ value for x in self.images]
        self.extension = []
        self.dk = self.derivative[0]
        for j in range(ell):
            coefficients, eta = extend(field, coefficients, 1 << (k + j))
            self.extension.append(eta)
            self.dk = field.mul(eta, self.dk)
        self.inverse_dk = field.inv(self.dk)
        self.scale = [field.mul(d, self.inverse_dk) for d in self.derivative]
        self.forward_offset = [self.suffix_values((1 << j) - 1)[j + 1] for j in range(k)]

    def suffix_values(self, x):
        values = [0] * (self.k + 1)
        values[self.k] = x
        for r in range(self.k - 1, -1, -1):
            z = values[r + 1]
            values[r] = self.field.mul(z, z) ^ self.field.mul(self.eta[r], z)
        return values

    def full_value(self, suffix):
        value = suffix[0]
        for eta in self.extension:
            value = self.field.mul(value, value) ^ self.field.mul(eta, value)
        return value


@dataclass(frozen=True)
class Coset:
    suffix: int
    offset: int
    alpha: int
    row_delta: int
    column_delta: int
    coefficient: int
    weights: tuple


class RoutingIndex:
    def __init__(self, field, circuit, matrix_number):
        require(type(matrix_number) is int and 0 <= matrix_number < 3, 'matrix number')
        self.field, self.circuit = field, circuit
        self.matrix = circuit.matrices[matrix_number]
        self.nested = NestedSubspaces(field, circuit.k, circuit.side.bit_length() - 1)
        self.size = circuit.size * circuit.side
        self.cosets = []
        k, lane_count = circuit.k, circuit.size
        for s, slot in enumerate(self.matrix):
            base = s << k
            if slot.mode in ('same', 'xor') and slot.mask == 'all':
                parts = [(0, 0, self.nested.images[s])]
            else:
                backward = slot.mode == 'prev' or slot.mask == 'not_first'
                require((backward and slot.mode in ('prev', 'same')
                         and slot.mask in ('all', 'not_first'))
                        or (not backward and slot.mode in ('next', 'same')
                            and slot.mask in ('all', 'not_last')), 'unsupported mixed boundary')
                base_values = self.nested.suffix_values(base)
                parts = []
                for j in range(k):
                    offset = 1 << j if backward else (1 << j) - 1
                    shift = self.nested.eta[j] if backward else self.nested.forward_offset[j]
                    parts.append((j + 1, offset, base_values[j + 1] ^ shift))
                last = 0 if backward else lane_count - 1
                parts.append((k, last, base ^ last))
            for r, lane, alpha in parts:
                row, target, column, a = slot.at(lane, lane_count)
                rho = (s ^ row) << k
                gamma = ((s ^ column) << k) ^ lane ^ target
                scale = self.nested.scale[r]
                normalized = field.mul(a, self.nested.inverse_dk)
                weights = (field.mul(gamma, scale), field.mul(rho, scale),
                           field.mul(normalized, scale))
                self.cosets.append(Coset(r, base ^ lane, alpha, rho, gamma, a, weights))

    def table(self, x):
        require(type(x) is int and 0 <= x < self.size, 'index-domain point')
        lane, slot = x & (self.circuit.size - 1), x >> self.circuit.k
        row, target, column, a = self.matrix[slot].at(lane, self.circuit.size)
        return (self.circuit.address(target, column), self.circuit.address(lane, row),
                self.field.mul(a, self.nested.inverse_dk))

    def evaluate(self, x):
        require(type(x) is int and 0 <= x < self.field.size, 'field point')
        if x < self.size:
            return self.table(x)
        suffix = self.nested.suffix_values(x)
        numerator = self.nested.full_value(suffix)
        inverses = self.field.inverses([suffix[c.suffix] ^ c.alpha for c in self.cosets])
        out = [x, x, 0]
        for c, inverse in zip(self.cosets, inverses):
            indicator_factor = self.field.mul(numerator, inverse)
            for j in range(3):
                out[j] ^= self.field.mul(c.weights[j], indicator_factor)
        return tuple(out)
