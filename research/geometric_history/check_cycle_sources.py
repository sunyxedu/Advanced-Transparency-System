"""Causal block sources checked against an independently materialized circuit.

The small arithmetic machine is not the raw verifier or Merkle-RAM compiler.
Reference trace arrays are confined to this check, not the source adapter.
"""

import json

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, rejected
from .cycle_index import CycleIndex, CycleSlot
from .cycle_sources import CycleSources, CycleLincheckStreams
from .recomputed_lde import AdditiveBasis


def templates():
    a = [CycleSlot(0, 1),
         CycleSlot(1, 5), CycleSlot(1, 4), CycleSlot(1, 6),
         CycleSlot(2, 1, mask='not_first'), CycleSlot(2, 6, 'prev', mask='not_first'),
         CycleSlot(3, 0, mask='not_first'), CycleSlot(3, 0, 'prev', mask='not_first'),
         CycleSlot(4, 2, mask='not_first'), CycleSlot(4, 2, 'prev', mask='not_first'),
         CycleSlot(5, 6, mask='last'), CycleSlot(5, 2, mask='last')]
    # The predecessor's constant wire enforces the next constant to stay one.
    # Multiplying this linking constraint by the NEW constant would admit zero.
    b = [CycleSlot(0, 1), CycleSlot(1, 0), CycleSlot(2, 0),
         CycleSlot(3, 0, 'prev', mask='not_first'), CycleSlot(4, 0), CycleSlot(5, 0)]
    c = [CycleSlot(0, 5)]
    return tuple(tuple(matrix + [CycleSlot(6, j, coefficient=0)
                                 for j in range(16 - len(matrix))]) for matrix in (a, b, c))


def machine_blocks(field, inputs, initial, expected):
    """One scalar state plus the current fixed-size block, with input charged."""
    state = initial
    for value in inputs:
        square = field.mul(state, state)
        following = square ^ value
        block = (1, state, expected, 0, value, square, following) + (0,) * 9
        yield block
        state = following


def dense_product(field, entries, values):
    out = [0] * len(values)
    for row, column, coefficient in entries:
        out[row] ^= field.mul(coefficient, values[column])
    return tuple(out)


def main():
    field = BinaryField()
    basis = AdditiveBasis(field, tuple(1 << j for j in range(15)))
    counts = dict(machines=0, matrices=0, wire_values=0, row_values=0,
                  oracle_values=0, invalid_transitions=0, malformed_rejections=0,
                  adapter_peak_blocks=0, reset_passes=0)
    for cycles in (2, 4, 8):
        inputs, initial = tuple(17 * j + 9 for j in range(cycles)), 13
        expected = initial
        for value in inputs:
            expected = field.mul(expected, expected) ^ value
        factory = lambda: machine_blocks(field, inputs, initial, expected)
        full = tuple(value for block in factory() for value in block)
        products, indices, sources = [], [], []
        for slots in templates():
            index = CycleIndex(field, cycles, slots)
            source = CycleSources(index, factory)
            assert tuple(source.wires()) == full
            actual = tuple(source.products())
            assert actual == dense_product(field, tuple(index.entries()), full)
            assert source.stats['peak_adapter_blocks'] == 2
            assert source.stats['passes'] == 2 and source.stats['blocks'] == 2 * cycles
            counts['matrices'] += 1
            counts['wire_values'] += len(full)
            counts['row_values'] += len(actual)
            products.append(actual)
            indices.append(index)
            sources.append(source)
        assert all(field.mul(a, b) == c for a, b, c in zip(*products))
        # Nonlocal-link and boundary substitutions must fail the actual R1CS.
        for position in (16 + 1, 16, len(full) - 16 + 2, len(full) - 16 + 6):
            changed = list(full)
            changed[position] ^= 1
            altered = [dense_product(field, tuple(index.entries()), changed) for index in indices]
            assert any(field.mul(a, b) != c for a, b, c in zip(*altered))
            counts['invalid_transitions'] += 1
        for source in sources:
            size, k = source.index.size, source.index.size.bit_length() - 1
            stream = CycleLincheckStreams(basis, source, k + 1, k - 1, 4096, 32768, 32769)
            first = tuple(stream.first_native())
            total = 0
            for value in first:
                total ^= value
            assert total == 0
            reference = LagrangeReference(field, tuple(range(size)), first)
            actual = tuple(stream.oracle('g1'))
            assert actual == tuple(reference.evaluate(4096 ^ i) for i in range(2 * size))
            assert stream.stats['matrix_passes'] == 0
            assert source.stats['peak_adapter_blocks'] == 2
            counts['oracle_values'] += len(actual)
            counts['reset_passes'] += source.stats['passes']
        counts['adapter_peak_blocks'] = max(counts['adapter_peak_blocks'],
                                           max(s.stats['peak_adapter_blocks'] for s in sources))
        counts['machines'] += 1
    index = indices[0]
    correct = tuple(factory())
    for bad in (correct[:-1], correct + correct[:1],
                (correct[0][:-1],) + correct[1:],
                ((True,) + correct[0][1:],) + correct[1:]):
        counts['malformed_rejections'] += rejected(
            lambda: tuple(CycleSources(index, lambda: iter(bad)).products()))
    noncausal = CycleIndex(field, 2, (CycleSlot(0, 0, 'next'), CycleSlot(1, 1)))
    counts['malformed_rejections'] += rejected(
        lambda: tuple(CycleSources(noncausal, lambda: iter(((1, 2), (3, 4)))).products()))
    wrong_basis = AdditiveBasis(field, (2, 1) + tuple(1 << j for j in range(2, 15)))
    counts['malformed_rejections'] += rejected(
        lambda: CycleLincheckStreams(wrong_basis, sources[0], k + 1, k - 1, 4096, 32768, 32769))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
