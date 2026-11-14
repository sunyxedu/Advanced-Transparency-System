"""Column-local regeneration for the canonical routing R1CS component.

Only local slot groups are stored. Native witness streams and their space
remain caller obligations; this module is not a proof-system backend.
"""

from .counted_history import require
from .recomputed_lincheck import LincheckStreams


class RoutingColumnSource:
    def __init__(self, circuit, matrix_number):
        require(type(matrix_number) is int and 0 <= matrix_number < 3, 'matrix number')
        self.circuit = circuit
        self.matrix = circuit.matrices[matrix_number]
        groups = [[] for _ in range(circuit.side)]
        for slot in self.matrix:
            if slot.coefficient:
                groups[slot.column].append(slot)
        self.groups = tuple(tuple(group) for group in groups)
        self.size = circuit.size * circuit.side

    def entries(self):
        """Canonical sparse-index order, including the original zero padding."""
        circuit = self.circuit
        for slot in self.matrix:
            for lane in range(circuit.size):
                row, target, column, value = slot.at(lane, circuit.size)
                yield circuit.address(lane, row), circuit.address(target, column), value

    def column_entries(self, column, stats=None):
        require(type(column) is int and 0 <= column < self.size, 'column index')
        circuit = self.circuit
        target, wire = column & (circuit.size - 1), column >> circuit.k
        for slot in self.groups[wire]:
            if stats is not None:
                stats['slot_candidates'] = stats.get('slot_candidates', 0) + 1
            if slot.mode == 'same':
                lane = target
            elif slot.mode == 'xor':
                lane = target ^ (1 << slot.bit)
            elif slot.mode == 'next':
                lane = (target - 1) % circuit.size
            elif slot.mode == 'prev':
                lane = (target + 1) % circuit.size
            else:
                raise ValueError('lane map')
            row, mapped, _, coefficient = slot.at(lane, circuit.size)
            require(mapped == target, 'inverse lane map')
            if coefficient:
                if stats is not None:
                    stats['column_entries'] = stats.get('column_entries', 0) + 1
                yield circuit.address(lane, row), coefficient

    def transpose_values(self, basis, alpha, stats=None):
        field, dimension = basis.field, self.size.bit_length() - 1
        require(type(alpha) is int and 0 <= alpha < field.size, 'transpose challenge')
        numerator = basis.vanish(dimension, alpha)
        require(numerator != 0, 'challenge inside H')
        if stats is not None:
            stats['column_passes'] = stats.get('column_passes', 0) + 1
        for column in range(self.size):
            out = 0
            for row, coefficient in self.column_entries(column, stats):
                weight = field.mul(numerator, field.inv(alpha ^ basis.point(row)))
                out ^= field.mul(weight, coefficient)
            yield out


class RoutingLincheckStreams(LincheckStreams):
    """Same Fractal oracles with an exact compact routing-column source."""

    def __init__(self, basis, circuit, matrix_number, output_log, buffer_log,
                 output_shift, z, mz, alpha, beta):
        self.columns = RoutingColumnSource(circuit, matrix_number)
        source_log = self.columns.size.bit_length() - 1
        super().__init__(basis, source_log, output_log, buffer_log, output_shift,
                         self.columns.entries, z, mz, alpha, beta)

    def t_native(self):
        yield from self.columns.transpose_values(self.basis, self.alpha, self.stats)
