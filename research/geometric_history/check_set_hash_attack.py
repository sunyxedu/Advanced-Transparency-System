"""Independent kernel checks for the known one-bit recursion, not timings."""

from itertools import product
import json
from random import Random

from .check_streamed_primitives import rejected
from .set_hash_attack import binary_relation, required_columns


def check(dimension, bits, vectors):
    relation = binary_relation(dimension, bits, vectors)
    support, work = relation.support, relation.work
    count, modulus = len(vectors), 1 << bits
    assert support and len(set(support)) == len(support)
    assert all(type(i) is int and 0 <= i < count for i in support)
    # Direct sums of the original matrix, independent of the recursion.
    assert all(sum(vectors[i][j] for i in support) % modulus == 0
               for j in range(dimension))
    assert work['blocks'] == (count - 1) // dimension
    assert work['levels'] == bits
    assert work['coordinate_additions'] <= dimension * (dimension + 1) * work['blocks']
    assert work['eliminations'] <= dimension * (dimension + 1) * work['blocks']
    assert work['support_copies'] <= bits * count
    return len(support)


def main():
    counts = dict(exhaustive_matrices=0, random_matrices=0, structured_matrices=0,
                  checked_support_entries=0, rejected_inputs=0)
    rng = Random(2026111411)
    for dimension, bits in ((1, 1), (1, 2), (2, 1)):
        count = required_columns(dimension, bits)
        for flat in product(range(1 << bits), repeat=count * dimension):
            vectors = tuple(tuple(flat[at:at + dimension])
                            for at in range(0, len(flat), dimension))
            counts['checked_support_entries'] += check(dimension, bits, vectors)
            counts['exhaustive_matrices'] += 1
    for dimension in range(1, 6):
        for bits in range(1, 5):
            count, modulus = required_columns(dimension, bits), 1 << bits
            for trial in range(6):
                vectors = tuple(tuple(rng.randrange(modulus) for _ in range(dimension))
                                for _ in range(count))
                counts['checked_support_entries'] += check(dimension, bits, vectors)
                counts['random_matrices'] += 1
            for row in ((0,) * dimension, (1,) * dimension, (modulus - 1,) * dimension):
                counts['checked_support_entries'] += check(dimension, bits, (row,) * count)
                counts['structured_matrices'] += 1
    for dimension, bits in ((0, 1), (1, 0), (-1, 2), (True, 2), (2, False), (1.0, 2)):
        counts['rejected_inputs'] += rejected(lambda: required_columns(dimension, bits))
    valid = ((0, 0),) * 9
    for invalid in ((), valid[:-1], valid + ((0, 0),), list(valid),
                    ((0,),) + valid[1:], ((-1, 0),) + valid[1:],
                    ((4, 0),) + valid[1:], ((True, 0),) + valid[1:],
                    ((0.0, 0),) + valid[1:], ([0, 0],) + valid[1:]):
        counts['rejected_inputs'] += rejected(lambda: binary_relation(2, 2, invalid))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
