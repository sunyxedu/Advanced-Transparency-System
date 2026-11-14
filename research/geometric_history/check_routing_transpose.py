"""Independent dense checks of compact column enumeration and oracle equality.

Dense matrices and witness tables exist only in these small test fixtures.
Counts are not wall-clock benchmarks or measurements of full prover memory.
"""

import json

from .binary_field import BinaryField
from .recomputed_lde import AdditiveBasis
from .recomputed_lincheck import LincheckStreams
from .routing_circuit import build_circuit
from .routing_transpose import RoutingColumnSource, RoutingLincheckStreams


def main():
    field = BinaryField(0x1100B)
    basis = AdditiveBasis(field, tuple(1 << j for j in range(16)))
    counts = dict(matrices=0, columns=0, sparse_entries=0, transpose_values=0,
                  slot_candidates=0, oracle_values=0, column_passes=0,
                  malformed_rejections=0)
    for lanes, width in ((2, 1), (2, 3), (4, 1), (4, 2), (8, 1)):
        circuit = build_circuit(lanes, width)
        expanded = circuit.expand()
        size = lanes * circuit.side
        k = size.bit_length() - 1
        # An arbitrary vector tests every matrix without borrowing a valid
        # circuit-witness construction or assuming the product constraints.
        z = tuple((i * 57 + 31) % field.size for i in range(size))
        for number, entries in enumerate(expanded):
            source = RoutingColumnSource(circuit, number)
            assert tuple(source.entries()) == tuple(entries[i] for i in range(size))
            dense_columns = [[] for _ in range(size)]
            mz = [0] * size
            for row, column, coefficient in entries.values():
                if coefficient:
                    dense_columns[column].append((row, coefficient))
                    mz[row] ^= field.mul(coefficient, z[column])
            stats = {}
            for column in range(size):
                assert sorted(source.column_entries(column, stats)) == sorted(dense_columns[column])
            candidates = lanes * sum(bool(slot.coefficient) for slot in source.matrix)
            assert stats['slot_candidates'] == candidates <= size
            assert stats['column_entries'] == sum(len(column) for column in dense_columns)
            for alpha in (32768, 32769):
                actual = tuple(source.transpose_values(basis, alpha))
                reference = [0] * size
                numerator = basis.vanish(k, alpha)
                for row, column, coefficient in entries.values():
                    if coefficient:
                        weight = field.mul(numerator, field.inv(alpha ^ basis.point(row)))
                        reference[column] ^= field.mul(weight, coefficient)
                assert actual == tuple(reference)
                counts['transpose_values'] += size
            # A small end-to-end oracle comparison exercises integration,
            # including late g1 generation, without re-running all FFT tests.
            if lanes == 2 and width == 1:
                beta, shift, alpha = 32770, 4096, 32768
                fixed_z, fixed_mz = lambda: iter(z), lambda: iter(mz)
                old = LincheckStreams(basis, k, k + 1, k - 2, shift,
                                      source.entries, fixed_z, fixed_mz, alpha, beta)
                new = RoutingLincheckStreams(basis, circuit, number, k + 1, k - 2,
                                             shift, fixed_z, fixed_mz, alpha, beta)
                for name in ('t', 'g1'):
                    assert tuple(new.oracle(name)) == tuple(old.oracle(name))
                    counts['oracle_values'] += 2 * size
                expected_passes = 2 * ((2 * size) // (size // 4))
                assert new.stats['column_passes'] == expected_passes
                assert new.stats['slot_candidates'] == expected_passes * candidates
                assert new.stats['matrix_passes'] == 0
                counts['column_passes'] += expected_passes
            counts['matrices'] += 1
            counts['columns'] += size
            counts['sparse_entries'] += size
            counts['slot_candidates'] += candidates
    for action in (
        lambda: RoutingColumnSource(circuit, -1),
        lambda: tuple(source.column_entries(-1)),
        lambda: tuple(source.column_entries(source.size)),
        lambda: tuple(source.transpose_values(basis, 0)),
    ):
        try:
            action()
        except ValueError:
            counts['malformed_rejections'] += 1
        else:
            raise AssertionError('malformed input accepted')
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
