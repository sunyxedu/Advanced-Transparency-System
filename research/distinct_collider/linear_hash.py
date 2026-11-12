"""Exact finite-field/hash algebra for a diagnostic, not an authenticated log.

This is field multiplication followed by projection. It is deliberately a
different family from the reference log's integer multiply-shift function.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Field:
    degree: int
    polynomial: int

    def __post_init__(self):
        if self.degree < 1 or self.polynomial.bit_length() != self.degree + 1:
            raise ValueError('polynomial degree')
        if not self.polynomial & 1:
            raise ValueError('zero constant term')
        # Irreducibility is an explicit caller premise, checked independently
        # for all fields used by the diagnostic.

    @property
    def size(self):
        return 1 << self.degree

    def multiply(self, a, b):
        if not 0 <= a < self.size or not 0 <= b < self.size:
            raise ValueError('field element')
        value = 0
        while b:
            if b & 1:
                value ^= a
            b >>= 1
            a <<= 1
            if a & self.size:
                a ^= self.polynomial
        return value

    def fingerprint(self, seed, key, bits):
        if not 1 <= bits <= self.degree or not 1 <= seed < self.size:
            raise ValueError('projection or nonzero seed')
        return self.multiply(seed, key) >> (self.degree - bits)


@dataclass(frozen=True)
class Affine:
    dimension: int
    rank: int
    particular: int
    basis: tuple

    def solution(self, index):
        if not 0 <= index < (1 << len(self.basis)):
            raise ValueError('solution index')
        value = self.particular
        for bit, vector in enumerate(self.basis):
            if (index >> bit) & 1:
                value ^= vector
        return value

    def outside(self, forbidden):
        """At most |forbidden|+1 candidates; no enumeration of a huge fiber."""
        for index in range(min(len(forbidden) + 1, 1 << len(self.basis))):
            value = self.solution(index)
            if value not in forbidden:
                return value
        return None


def solve(rows, rhs, dimension):
    """RREF over GF(2), including deficient and inconsistent systems."""
    if dimension < 0 or len(rows) != len(rhs):
        raise ValueError('system dimensions')
    mask = (1 << dimension) - 1
    if any(type(row) is not int or not 0 <= row <= mask for row in rows):
        raise ValueError('row')
    if any(type(value) is not int or value not in (0, 1) for value in rhs):
        raise ValueError('right side')
    equations = [row | (value << dimension) for row, value in zip(rows, rhs)]
    pivots = []
    for column in range(dimension):
        selected = next((i for i in range(len(pivots), len(equations))
                         if (equations[i] >> column) & 1), None)
        if selected is None:
            continue
        position = len(pivots)
        equations[position], equations[selected] = equations[selected], equations[position]
        for i in range(len(equations)):
            if i != position and (equations[i] >> column) & 1:
                equations[i] ^= equations[position]
        pivots.append(column)
    if any(row & mask == 0 and row >> dimension for row in equations):
        return None
    particular = sum((equations[i] >> dimension) << column
                     for i, column in enumerate(pivots))
    basis = []
    for free in range(dimension):
        if free not in pivots:
            vector = 1 << free
            for i, column in enumerate(pivots):
                vector |= ((equations[i] >> free) & 1) << column
            basis.append(vector)
    return Affine(dimension, len(pivots), particular, tuple(basis))


def restricted_rows(field, seeds, dimension, bits):
    if not 0 <= dimension <= field.degree:
        raise ValueError('subspace dimension')
    rows = []
    for seed in seeds:
        columns = [field.fingerprint(seed, 1 << i, bits) for i in range(dimension)]
        rows.extend(sum(((column >> bit) & 1) << i
                        for i, column in enumerate(columns)) for bit in range(bits))
    return rows


def collision_fiber(field, seeds, targets, dimension, bits):
    if len(seeds) != len(targets):
        raise ValueError('targets')
    rows = restricted_rows(field, seeds, dimension, bits)
    rhs = [(field.fingerprint(seed, target, bits) >> bit) & 1
           for seed, target in zip(seeds, targets) for bit in range(bits)]
    return solve(rows, rhs, dimension)
