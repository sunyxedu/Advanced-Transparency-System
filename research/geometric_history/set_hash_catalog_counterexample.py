"""Negative full-raw examples for an underparameterized set-hash relation.

The weak relation below is deliberately NOT a secure backend. It computes
both sums from actual raw and catalog data, making the known small-modulus
attack independent of missing count, ordering, or Merkle checks. No deployed
LtHash parameter or succinct argument is implemented here.
"""

from dataclasses import dataclass, replace
from hashlib import shake_256
import json

from .counted_history import build_tree, require
from .forest_raw_catalog import Statement, source_projection, valid_hash
from .set_hash_attack import binary_relation, required_columns
from .static_raw_catalog import DOMAIN, entries
from .streamed_openings import Cursor


@dataclass(frozen=True)
class ToyProfile:
    dimension: int
    bits: int

    def __post_init__(self):
        required_columns(self.dimension, self.bits)

    @property
    def modulus(self):
        return 1 << self.bits


def _row(row, first, stop):
    require(type(row) is tuple and len(row) == 3, 'catalog row shape')
    key, ordinal, value = row
    require(type(key) is int and 0 <= key < 1 << 256
            and type(ordinal) is int and first <= ordinal < stop
            and valid_hash(value), 'catalog row fields')


def vector_hash(profile, context, first, stop, row):
    require(type(profile) is ToyProfile and type(context) is str
            and type(first) is int and type(stop) is int and 0 <= first < stop,
            'toy vector-hash profile/context')
    _row(row, first, stop)
    message = json.dumps([context, 'set-hash-counterexample-v1', profile.dimension,
                          profile.bits, first, stop, row],
                         separators=(',', ':'), ensure_ascii=True).encode()
    width = (profile.bits + 7) // 8
    expanded = shake_256(message).digest(width * profile.dimension)
    return tuple(int.from_bytes(expanded[at:at + width], 'little') % profile.modulus
                 for at in range(0, len(expanded), width))


def row_sum(profile, context, first, stop, rows):
    total = [0] * profile.dimension
    for row in rows:
        for j, value in enumerate(vector_hash(profile, context, first, stop, row)):
            total[j] = (total[j] + value) % profile.modulus
    return tuple(total)


@dataclass(frozen=True)
class SetWitness:
    records: object
    rows: object


def check_weak_relation(profile, statement, witness):
    """Full-witness checker for the INSECURE tiny-parameter candidate."""
    require(type(profile) is ToyProfile and type(statement) is Statement
            and type(witness) is SetWitness, 'weak relation shape')
    actual, roots, work = source_projection(statement.context, statement.first,
                                             statement.stop, witness.records)
    require(roots == statement.source_roots and work['raw_bytes'] == statement.raw_bytes
            and len(actual) == statement.count, 'actual source/counter mismatch')
    stream = Cursor(witness.rows)
    ordered = tuple(stream.take('missing catalog row') for _ in range(statement.count))
    stream.finish('extra catalog row')
    for row in ordered:
        _row(row, statement.first, statement.stop)
    require(all(a[:2] < b[:2] for a, b in zip(ordered, ordered[1:])), 'strict catalog order')
    require(build_tree(statement.context, DOMAIN, ordered).root == statement.root,
            'catalog Merkle root')
    require(row_sum(profile, statement.context, statement.first, statement.stop, actual)
            == row_sum(profile, statement.context, statement.first, statement.stop, ordered),
            'set fingerprint mismatch')
    return ordered, dict(work, vector_hashes=2 * statement.count)


@dataclass(frozen=True)
class Counterexample:
    genuine: Statement
    forged: Statement
    witness: SetWitness
    genuine_rows: tuple
    replacement_records: tuple
    changed_ordinals: tuple
    subset_relation: object
    pair_vector_hashes: int


def forge_catalog(profile, context, first, records, replacements):
    """Keep the raw source fixed and flip a subset of equal-length records.

    replacements contains exactly (dimension+1)**bits (local index, raw)
    pairs. Each selected candidate has the original nonempty canonical keys.
    """
    require(type(profile) is ToyProfile and type(records) is tuple and records
            and all(type(raw) is bytes for raw in records), 'attack source')
    require(type(replacements) is tuple
            and len(replacements) == required_columns(profile.dimension, profile.bits)
            and all(type(pair) is tuple and len(pair) == 2 for pair in replacements),
            'attack pair count/shape')
    require(all(type(i) is int and 0 <= i < len(records) and type(raw) is bytes
                for i, raw in replacements)
            and len({i for i, _ in replacements}) == len(replacements), 'attack pair indices')
    stop = first + len(records)
    values, roots, work = source_projection(context, first, stop, records)
    differences, hash_calls = [], 0
    for index, alternative in replacements:
        original = records[index]
        require(original != alternative and len(original) == len(alternative), 'distinct equal-length pair')
        left = entries(context, first + index, (original,))
        right = entries(context, first + index, (alternative,))
        require(left and tuple(row[:2] for row in left) == tuple(row[:2] for row in right)
                and all(a[2] != b[2] for a, b in zip(left, right)), 'nonempty equal-key pair')
        a = row_sum(profile, context, first, stop, left)
        b = row_sum(profile, context, first, stop, right)
        differences.append(tuple((x - y) % profile.modulus for x, y in zip(a, b)))
        hash_calls += len(left) + len(right)
    subset = binary_relation(profile.dimension, profile.bits, tuple(differences))
    replaced = list(records)
    for i in subset.support:
        index, alternative = replacements[i]
        replaced[index] = alternative
    replaced = tuple(replaced)
    genuine_rows = tuple(sorted(values, key=lambda row: row[:2]))
    forged_rows = tuple(sorted(entries(context, first, replaced), key=lambda row: row[:2]))
    genuine = Statement(context, first, stop, work['raw_bytes'], len(values), roots,
                        build_tree(context, DOMAIN, genuine_rows).root)
    forged = replace(genuine, root=build_tree(context, DOMAIN, forged_rows).root)
    assert forged_rows != genuine_rows and len(forged_rows) == len(genuine_rows)
    changed = tuple(first + replacements[i][0] for i in subset.support)
    return Counterexample(genuine, forged, SetWitness(records, forged_rows), genuine_rows,
                          replaced, changed, subset, hash_calls)
