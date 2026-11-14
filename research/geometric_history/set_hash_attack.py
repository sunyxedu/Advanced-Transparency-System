"""Known one-bit subset recursion for negative set-hash diagnostics.

Given (dimension + 1)**bits vectors modulo 2**bits, find a nonempty
binary kernel relation. This is the Regev--CLZ recursion, not a new attack
or a secure hashing primitive. Large-parameter attacks are not attempted.
"""

from dataclasses import dataclass

from .counted_history import require


def required_columns(dimension, bits):
    require(type(dimension) is int and dimension > 0
            and type(bits) is int and bits > 0, 'positive integer profile')
    return (dimension + 1) ** bits


@dataclass(frozen=True)
class Relation:
    support: tuple
    work: dict


def _dependence(vectors, dimension, bit, work):
    """Find a binary dependence among dimension+1 projected columns."""
    basis = {}
    for column, vector in enumerate(vectors):
        value = sum(((entry >> bit) & 1) << row for row, entry in enumerate(vector))
        support = 1 << column
        while value:
            pivot = value.bit_length() - 1
            if pivot not in basis:
                basis[pivot] = value, support
                break
            old_value, old_support = basis[pivot]
            value ^= old_value
            support ^= old_support
            work['eliminations'] += 1
        if not value:
            return tuple(i for i in range(len(vectors)) if support >> i & 1)
    raise AssertionError('dimension+1 binary columns were independent')


def binary_relation(dimension, bits, vectors):
    count = required_columns(dimension, bits)
    modulus, arity = 1 << bits, dimension + 1
    require(type(vectors) is tuple and len(vectors) == count
            and all(type(v) is tuple and len(v) == dimension
                    and all(type(x) is int and 0 <= x < modulus for x in v)
                    for v in vectors), 'matrix dimensions/residues')
    work = dict(columns=count, dimension=dimension, bits=bits, levels=0,
                blocks=0, eliminations=0, coordinate_additions=0, support_copies=0)
    current = [(v, (i,)) for i, v in enumerate(vectors)]
    for bit in range(bits):
        following = []
        for at in range(0, len(current), arity):
            block = current[at:at + arity]
            chosen = _dependence(tuple(v for v, _ in block), dimension, bit, work)
            value, support = [0] * dimension, []
            for i in chosen:
                vector, indices = block[i]
                for j, entry in enumerate(vector):
                    value[j] = (value[j] + entry) % modulus
                    work['coordinate_additions'] += 1
                support.extend(indices)
                work['support_copies'] += len(indices)
            following.append((tuple(value), tuple(support)))
            work['blocks'] += 1
        current = following
        work['levels'] += 1
    value, support = current[0]
    assert value == (0,) * dimension and support
    return Relation(support, work)
