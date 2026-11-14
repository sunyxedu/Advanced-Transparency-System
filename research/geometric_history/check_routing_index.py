"""Independent dense interpolation and operation counts for compact indices."""

from dataclasses import replace
from random import Random
import json

from .binary_field import BinaryField
from .routing_circuit import build_circuit
from .routing_index import RoutingIndex


def product(field, values):
    out = 1
    for value in values:
        out = field.mul(out, value)
    return out


class DenseReference:
    """Uses only explicitly expanded matrices and full-domain products."""
    def __init__(self, field, entries):
        self.field, self.entries = field, entries
        self.labels = tuple(sorted(entries))
        assert self.labels == tuple(range(len(entries)))
        # All additive-domain derivatives agree by translation.
        self.derivative = product(field, self.labels[1:])
        for a in (self.labels[0], self.labels[len(entries) // 2], self.labels[-1]):
            assert product(field, (a ^ b for b in self.labels if a != b)) == self.derivative

    def evaluate(self, x, transpose=True, raw=False):
        inv_h = self.field.inv(self.derivative)
        if raw:
            inv_h = self.field.mul(inv_h, inv_h)
        def table(label):
            row, column, a = self.entries[label]
            pair = (column, row) if transpose else (row, column)
            return pair + (self.field.mul(a, inv_h),)
        if x in self.entries:
            return table(x)
        factor = self.field.mul(product(self.field, (x ^ a for a in self.labels)),
                                self.field.inv(self.derivative))
        inverses = self.field.inverses([x ^ a for a in self.labels])
        out = [0, 0, 0]
        for a, reciprocal in zip(self.labels, inverses):
            weight = self.field.mul(factor, reciprocal)
            for j, value in enumerate(table(a)):
                out[j] ^= self.field.mul(weight, value)
        return tuple(out)


class CountedField(BinaryField):
    def __init__(self):
        self.calls, self.inversions = 0, 0
        # GCM's irreducible polynomial; constructor verifies irreducibility.
        super().__init__((1 << 128) | 0x87)

    def mul(self, a, b):
        self.calls += 1
        return super().mul(a, b)

    def inv(self, a):
        self.inversions += 1
        return super().inv(a)


def main():
    field, rng = BinaryField(), Random(202611141)
    counts = dict(layouts=0, sparse_slots=0, partition_points=0, cosets=0,
                  canonical_values=0, off_domain_values=0, direct_product_checks=0,
                  wrong_normalization=0, missing_transpose=0, wrong_increment=0,
                  missing_last_boundary=0, huge_profiles=[])
    for n in (2, 4, 8):
        for width in (1, 2):
            circuit = build_circuit(n, width)
            counts['layouts'] += 1
            explicit = circuit.expand()
            bad_xor = replace(circuit, matrices=tuple(tuple(
                replace(s, mode='xor', bit=0) if s.mode in ('next', 'prev') else s
                for s in matrix) for matrix in circuit.matrices))
            bad_boundary = replace(circuit, matrices=tuple(tuple(
                replace(s, mask='all') if s.mask == 'not_last' else s
                for s in matrix) for matrix in circuit.matrices))
            for m in range(3):
                index = RoutingIndex(field, circuit, m)
                # For the wrong-XOR negative oracle, simply expand the bad matrix;
                # it need not be in the compact encoder's permitted layout class.
                reference = DenseReference(field, explicit[m])
                xor_reference = DenseReference(field, bad_xor.expand()[m])
                boundary_reference = DenseReference(field, bad_boundary.expand()[m])
                assert index.nested.dk == reference.derivative
                c = sum(s.mode in ('next', 'prev') or s.mask != 'all' for s in circuit.matrices[m])
                assert len(index.cosets) == circuit.side + c * circuit.k
                counts['cosets'] += len(index.cosets)
                partition = {}
                for coset in index.cosets:
                    # Independent integer enumeration of the coset's free bits.
                    for free in range(1 << (circuit.k - coset.suffix)):
                        label = coset.offset ^ (free << coset.suffix)
                        assert label not in partition
                        partition[label] = coset
                        row, col, a = explicit[m][label]
                        assert (label ^ coset.row_delta, label ^ coset.column_delta,
                                coset.coefficient) == (row, col, a)
                assert set(partition) == set(explicit[m])
                counts['partition_points'] += len(partition)
                pairs = [(row, col) for row, col, _ in explicit[m].values()]
                assert len(set(pairs)) == index.size
                counts['sparse_slots'] += len(pairs)
                for label in explicit[m]:
                    assert index.evaluate(label) == reference.evaluate(label)
                    counts['canonical_values'] += 3
                points = [index.size, field.size - 1] + [rng.randrange(index.size, field.size) for _ in range(4)]
                for x in points:
                    value = index.evaluate(x)
                    assert value == reference.evaluate(x), (n, width, m, x)
                    counts['canonical_values'] += 3
                    counts['off_domain_values'] += 3
                    counts['wrong_normalization'] += int(value != reference.evaluate(x, raw=True))
                    counts['missing_transpose'] += int(value != reference.evaluate(x, transpose=False))
                    counts['wrong_increment'] += int(value != xor_reference.evaluate(x))
                    counts['missing_last_boundary'] += int(value != boundary_reference.evaluate(x))
                    suffix = index.nested.suffix_values(x)
                    for r in range(circuit.k + 1):
                        direct = product(field, (x ^ (i << r) for i in range(1 << (circuit.k - r))))
                        assert suffix[r] == direct
                        counts['direct_product_checks'] += 1
                    assert index.nested.full_value(suffix) == product(field, (x ^ y for y in range(index.size)))
                    counts['direct_product_checks'] += 1
    assert counts['wrong_normalization'] and counts['missing_transpose']
    assert counts['wrong_increment'] and counts['missing_last_boundary']
    # These matrices have more than a trillion lanes: a cold constructor must
    # not enumerate them. Count field operations, not elapsed time.
    large_field = CountedField()
    for k in (12, 24, 40):
        circuit = build_circuit(1 << k, 2)
        for m in range(3):
            before, inv_before = large_field.calls, large_field.inversions
            index = RoutingIndex(large_field, circuit, m)
            setup = large_field.calls - before
            setup_inversions = large_field.inversions - inv_before
            v, r = circuit.k + circuit.side.bit_length() - 1, len(index.cosets)
            assert setup <= 64 * (v * v + r)
            before, inv_before = large_field.calls, large_field.inversions
            value = index.evaluate((1 << v) ^ 127)
            query = large_field.calls - before
            assert query <= 64 * (v + r)
            assert large_field.inversions - inv_before == 1
            assert setup_inversions == 1
            assert all(0 <= x < large_field.size for x in value)
            counts['huge_profiles'].append(dict(lanes=1 << k, matrix=m, slots=index.size,
                                               cosets=r, setup_multiplications=setup,
                                               query_multiplications=query))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
