"""Exhaust all row/column addresses, also on arbitrary non-codeword inputs."""

import json
from random import Random

from .binary_field import BinaryField
from .check_recomputed_lde import rejected
from .recomputed_lde import AdditiveBasis
from .rs_row_addresses import locate
from .streamed_rs_rows import RSRows


def main():
    field, rng = BinaryField(), Random(202611145)
    counts = dict(fixtures=0, row_addresses=0, column_addresses=0,
                  input_bijection_positions=0, proof_bijection_positions=0,
                  invalid_rejections=0)
    vectors_list = [tuple(1 << i for i in range(10)),
                    tuple((1 << i) ^ rng.randrange(1 << i) for i in range(10))]
    for vectors in vectors_list:
        basis = AdditiveBasis(field, vectors)
        for k in (7, 8, 9):
            engine = RSRows(basis, k, 1 << 12)
            # No low-degree or cryptographic acceptance assumption is needed.
            original = tuple(rng.randrange(field.size) for _ in range(engine.size))
            proof = tuple(engine.values(lambda: iter(original)))
            oracles = dict(input=original, proof=proof)
            seen = dict(input=set(), proof=set())
            for row_index, row_basis, row in engine.rows(lambda: iter(original)):
                original_points = {
                    basis.point((row_index << engine.low) + i):
                    (row_index << engine.low) + i for i in range(engine.width)
                }
                for position, value in enumerate(row):
                    name, offset = locate(engine, 'row', row_index, position)
                    assert oracles[name][offset] == value
                    # Field-coordinate reference, independent of the address formula.
                    point = row_basis.point(position)
                    if point in original_points:
                        assert (name, offset) == ('input', original_points[point])
                    else:
                        assert name == 'proof'
                    assert offset not in seen[name]
                    seen[name].add(offset)
                    counts['row_addresses'] += 1
                for alpha_index in range(4 * engine.width):
                    name, offset = locate(engine, 'column', alpha_index, row_index)
                    assert oracles[name][offset] == row[alpha_index]
                    assert row_basis.point(alpha_index) == basis.point(alpha_index)
                    counts['column_addresses'] += 1
            assert seen['input'] == set(range(engine.size))
            assert seen['proof'] == set(range(7 * engine.size))
            counts['input_bijection_positions'] += len(seen['input'])
            counts['proof_bijection_positions'] += len(seen['proof'])
            counts['fixtures'] += 1

    for args in (('row', -1, 0), ('row', engine.row_count, 0), ('row', True, 0),
                 ('row', 0, -1), ('row', 0, 8 * engine.width), ('row', 0, True),
                 ('column', -1, 0), ('column', 4 * engine.width, 0),
                 ('column', True, 0), ('column', 0, -1),
                 ('column', 0, engine.row_count), ('column', 0, True),
                 ('unknown', 0, 0)):
        counts['invalid_rejections'] += rejected(lambda: locate(engine, *args))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
