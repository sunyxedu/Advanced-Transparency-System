"""Cross-check the new flat R1CS against the existing recursive router."""

from itertools import permutations
from random import Random
import json

from .binary_field import BinaryField
from .deterministic_routing import configure, route
from .routing_circuit import build_circuit, route_stages


def main():
    field, rng = BinaryField(), Random(14112026)
    counts = dict(layouts=0, permutations=0, constraints=0, malformed_rejections=0,
                  injective_sparse_slots=0, boundary_examples=0)
    # Field rejection is needed because off-domain interpolation assumes a field.
    try:
        BinaryField(0x10101)
    except ValueError:
        counts['malformed_rejections'] += 1
    else:
        raise AssertionError('reducible modulus accepted')
    for n in (2, 4, 8, 16):
        for width in (1, 3):
            circuit = build_circuit(n, width)
            counts['layouts'] += 1
            assert circuit.real_rows == (2 * circuit.k - 1) * (width + 2) + 3
            for matrix in circuit.expand():
                pairs = [(row, col) for row, col, _ in matrix.values()]
                assert len(set(pairs)) == n * circuit.side
                counts['injective_sparse_slots'] += len(pairs)
            choices = list(permutations(range(n))) if n <= 4 else []
            for _ in range(24):
                p = list(range(n)); rng.shuffle(p); choices.append(tuple(p))
            for p in choices:
                controls = configure(p)
                items = tuple(tuple(rng.randrange(field.size) for _ in range(width)) for _ in range(n))
                stages, _ = route_stages(items, controls)
                assert stages[-1] == route(items, controls)
                assert all(stages[-1][dst] == items[src] for src, dst in enumerate(p))
                values, public = circuit.witness(items, controls)
                assert circuit.accepts(field, values, public)
                counts['permutations'] += 1
                counts['constraints'] += n * circuit.real_rows
                mutations = [
                    (circuit.address(0, circuit.states[-1][0]), 1),
                    (circuit.address(1, circuit.accumulator), 1),
                    (circuit.address(n - 1, circuit.previous), 1),
                    (circuit.address(0, circuit.controls[0]), 2),
                    (circuit.address(0, circuit.controls[0]), 1),
                    (circuit.address(1, 0), 1),
                ]
                for pos, delta in mutations:
                    forged = values.copy(); forged[pos] ^= delta
                    assert not circuit.accepts(field, forged, public), (n, width, pos)
                    counts['malformed_rejections'] += 1
                all_zero = [0] * len(values)
                assert not circuit.accepts(field, all_zero, public)
                counts['malformed_rejections'] += 1
                # Generic source records need not satisfy a cyclic accumulator.
                total = 0
                for item in items:
                    total ^= item[0]
                counts['boundary_examples'] += int(total != 0)
            # Equal payloads cannot justify accepting non-Boolean controls.
            same = tuple((11,) * width for _ in range(n))
            values, public = circuit.witness(same, configure(tuple(range(n))))
            assert circuit.accepts(field, values, public)
            values[circuit.address(0, circuit.controls[0])] = 2
            values[circuit.address(1, circuit.controls[0])] = 2
            assert not circuit.accepts(field, values, public)
            counts['malformed_rejections'] += 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
