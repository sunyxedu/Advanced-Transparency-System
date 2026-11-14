"""Stream one level of the Ben-Sasson--Sudan additive RS proof table.

This is an honest algebraic source, not a proximity tester or a SNARK.
The caller owns the resettable input source and must release emitted rows.
"""

from dataclasses import dataclass

from .counted_history import require
from .recomputed_lde import AdditiveBasis


@dataclass(frozen=True)
class Restriction:
    kind: str
    index: int
    vectors: tuple
    values: tuple
    degree_bound: int  # Exclusive; this object is not a proof of the bound.


class RSRows:
    def __init__(self, basis, dimension, input_shift=0):
        require(type(dimension) is int and 7 <= dimension <= len(basis.vectors),
                'nontrivial RS dimension')
        require(type(input_shift) is int and 0 <= input_shift < basis.field.size,
                'RS input shift')
        self.basis, self.field = basis, basis.field
        self.dimension, self.input_shift = dimension, input_shift
        self.low = dimension // 2
        self.width, self.size = 1 << self.low, 1 << dimension
        self.row_count = self.size // self.width

    def row_basis(self, index):
        require(type(index) is int and 0 <= index < self.row_count, 'RS row index')
        beta = self.basis.point(index << self.low)
        extra = self.basis.vectors[self.low + 2] if index < 4 else beta
        return AdditiveBasis(self.field, self.basis.vectors[:self.low + 2] + (extra,))

    def rows(self, source, stats=None):
        """Read P(input_shift + L) once, in binary-basis order.

        Yield (row index, row basis, all 8b augmented row values). These are
        evaluations of the row polynomial for the translated P(input_shift+X).
        Live arrays use O(b + log^2 N) field cells PLUS the source and consumer.
        Counters record traversal sizes; they do not measure process memory.
        """
        if stats is None:
            stats = {}
        for name in ('input_passes', 'source_values', 'rows', 'augmented_values',
                     'max_row_values', 'proof_values'):
            stats.setdefault(name, 0)
        stream, missing = iter(source()), object()
        stats['input_passes'] += 1
        for index in range(self.row_count):
            beta = self.basis.point(index << self.low)
            values = [next(stream, missing) for _ in range(self.width)]
            require(all(type(x) is int and 0 <= x < self.field.size for x in values),
                    'RS source value or length')
            stats['source_values'] += self.width
            coefficients = self.basis.transform(values, self.low, beta, inverse=True)
            del values
            row_basis = self.row_basis(index)
            coefficients.extend([0] * (7 * self.width))
            row = row_basis.transform(coefficients, self.low + 3)
            del coefficients
            stats['rows'] += 1
            stats['augmented_values'] += len(row)
            stats['max_row_values'] = max(stats['max_row_values'], len(row))
            yield index, row_basis, tuple(row)
            del row, row_basis
        require(next(stream, missing) is missing, 'long RS source')

    def values(self, source, stats=None):
        """Emit the 7N first-oracle values, omitting original input positions."""
        if stats is None:
            stats = {}
        for index, row_basis, row in self.rows(source, stats):
            input_coset = index if index < 4 else 4
            for position, value in enumerate(row):
                if position >> self.low != input_coset:
                    stats['proof_values'] += 1
                    yield value
            del row, row_basis

    def select(self, kind, index, source, stats=None):
        """Regenerate once and collect only the challenged row or column.

        A column index specifies an element of L00 in its public basis order.
        The whole input is consumed, even for an early selected row.
        """
        require(kind in ('row', 'column'), 'RS restriction kind')
        limit = self.row_count if kind == 'row' else 4 * self.width
        require(type(index) is int and 0 <= index < limit, 'RS restriction index')
        selected, vectors = [], ()
        for row_index, row_basis, row in self.rows(source, stats):
            if kind == 'row' and row_index == index:
                selected.extend(row)
                vectors = row_basis.vectors
            elif kind == 'column':
                selected.append(row[index])
            del row, row_basis
        if kind == 'column':
            vectors = tuple(self.basis.vanish(self.low, vector)
                            for vector in self.basis.vectors[self.low:self.dimension])
        bound = self.width if kind == 'row' else self.row_count // 8
        return Restriction(kind, index, vectors, tuple(selected), bound)
