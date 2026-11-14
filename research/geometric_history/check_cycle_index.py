"""Independent dense interpolation checks of cycle-major matrix indices."""

import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import LagrangeReference, product, rejected
from .cycle_index import CycleIndex, CycleSlot
from .routing_circuit import build_circuit


def direct_entries(cycles, slots):
    side = len(slots)
    entries = []
    for cycle in range(cycles):
        for slot in slots:
            targets = {'same': cycle, 'xor': cycle ^ (1 << slot.bit),
                       'next': (cycle + 1) % cycles, 'prev': (cycle - 1) % cycles}
            disabled = ((slot.mask == 'first' and cycle != 0)
                        or (slot.mask == 'last' and cycle != cycles - 1)
                        or (slot.mask == 'not_first' and cycle == 0)
                        or (slot.mask == 'not_last' and cycle == cycles - 1))
            entries.append((cycle * side + slot.row, targets[slot.mode] * side + slot.column,
                            0 if disabled else slot.coefficient))
    return tuple(entries)


def check(field, cycles, slots, reference_entries, rng, counts):
    index = CycleIndex(field, cycles, slots)
    assert tuple(index.entries()) == reference_entries
    size = index.size
    derivative = product(field, range(1, size))
    assert derivative == index.nested.derivative_k
    reciprocal = field.inv(derivative)
    table = tuple((column, row, field.mul(value, reciprocal))
                  for row, column, value in reference_entries)
    for position, values in enumerate(table):
        assert index.table(position) == index.evaluate(position) == values
    references = [LagrangeReference(field, tuple(range(size)), [x[j] for x in table])
                  for j in range(3)]
    for x in [size, field.size - 1] + [rng.randrange(size, field.size) for _ in range(9)]:
        assert index.evaluate(x) == tuple(ref.evaluate(x) for ref in references)
        counts['off_domain_values'] += 3
    columns = [[] for _ in range(size)]
    for row, column, value in reference_entries:
        if value:
            columns[column].append((row, value))
    for column in range(size):
        assert sorted(index.column_entries(column)) == sorted(columns[column])
    assert len(index.cosets) <= len(slots) * (cycles.bit_length())
    counts['layouts'] += 1
    counts['table_values'] += 3 * size
    counts['columns'] += size
    counts['coset_pieces'] += len(index.cosets)


def main():
    field, rng = BinaryField(), Random(202611143)
    counts = dict(layouts=0, table_values=0, off_domain_values=0, columns=0,
                  coset_pieces=0, malformed_rejections=0)
    for cycles, width in ((2, 1), (2, 3), (4, 1), (4, 2), (8, 1)):
        circuit = build_circuit(cycles, width)
        old = circuit.expand()

        def transpose_address(address):
            return (address & (cycles - 1)) * circuit.side + (address >> circuit.k)

        for number, slots in enumerate(circuit.matrices):
            entries = [None] * (cycles * circuit.side)
            for position, (row, column, value) in old[number].items():
                entries[transpose_address(position)] = (
                    transpose_address(row), transpose_address(column), value)
            check(field, cycles, slots, tuple(entries), rng, counts)
    # Exercise boundary-only rules, non-unit coefficients and cyclic maps
    # independently of the existing routing circuit's restricted slot set.
    profiles = [('same', mask) for mask in ('all', 'first', 'last', 'not_first', 'not_last')]
    profiles += [('prev', mask) for mask in ('all', 'first', 'not_first')]
    profiles += [('next', mask) for mask in ('all', 'last', 'not_last')]
    profiles += [('xor', 'all')]
    slots = tuple(CycleSlot(i, i ^ 1, mode, 1, mask, 7 * (i + 1))
                  for i, (mode, mask) in enumerate(profiles))
    slots += tuple(CycleSlot(12, i, coefficient=0) for i in range(16 - len(slots)))
    for cycles in (4, 8):
        check(field, cycles, slots, direct_entries(cycles, slots), rng, counts)
    for action in (
        lambda: CycleIndex(field, 3, slots),
        lambda: CycleIndex(field, 4, slots[:-1]),
        lambda: CycleIndex(field, 4, (CycleSlot(0, 0, 'prev', mask='last'),) * 2),
        lambda: CycleIndex(field, 4, (CycleSlot(0, 0, 'xor', bit=2),) * 2),
        lambda: CycleIndex(field, 4, (CycleSlot(0, 0, coefficient=True),) * 2),
        lambda: CycleIndex(field, 4, slots).evaluate(field.size),
        lambda: tuple(CycleIndex(field, 4, slots).column_entries(-1)),
    ):
        counts['malformed_rejections'] += rejected(action)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
