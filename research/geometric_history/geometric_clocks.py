"""Sparse binary-field clock-order component with an in-circuit order check.

This materializes a full assignment. It is not a memory checker, a CPU
compiler, or a succinct argument. Input clock wires must be connected to the
parent computation when this component is embedded in a larger relation.
"""

from .counted_history import require
from .phased_permutation import Constraint, Obligation, ProductCircuit


class ClockCircuit:
    def __init__(self, field, limit, queries):
        require(type(limit) is int and limit >= 1, 'clock limit')
        require(type(queries) is int and queries >= 0, 'query count')
        self.field, self.limit, self.queries = field, limit, queries
        self.length = limit + 1 + 3 * queries
        self.bound = max(2 * limit, self.length - 1)
        self.one, self.generator, self.generator_inverse = 0, 1, 2
        cursor = 3

        def allocate(count=1):
            nonlocal cursor
            indices = tuple(range(cursor, cursor + count))
            cursor += count
            return indices

        self.powers = (self.one,) + allocate(self.bound)
        self.accumulators = (self.one,) + allocate(self.bound)
        self.accumulator_inverse, = allocate()
        self.query_slots = tuple(allocate(6) for _ in range(queries))
        self.sorted_slots = allocate(self.length)
        self.advance_slots = allocate(self.length - 1)
        self.delta_slots = allocate(self.length - 1)
        self.early_size = cursor
        constraints = []

        def form(*indices):
            return tuple((i, 1) for i in indices)

        def gate(left, right, output):
            constraints.append(Constraint(form(*left), form(*right), form(*output)))

        for i in range(1, self.bound + 1):
            gate((self.generator,), (self.powers[i - 1],), (self.powers[i],))
            gate((self.accumulators[i - 1],), (self.powers[i], self.one), (self.accumulators[i],))
        gate((self.accumulators[-1],), (self.accumulator_inverse,), (self.one,))
        gate((self.generator,), (self.generator_inverse,), (self.one,))
        self.order_rows = len(constraints)
        for old, new, enabled, gap, inverse, multiplied in self.query_slots:
            gate((enabled,), (enabled, self.one), ())
            gate((old,), (gap,), (multiplied,))
            gate((enabled,), (new, multiplied), ())
            gate((gap, self.one), (inverse,), (self.one,))
            gate((enabled, self.one), (gap, self.generator), ())
        gate((self.sorted_slots[0],), (self.one,), (self.one,))
        gate((self.sorted_slots[-1], self.powers[limit]), (self.one,), ())
        for previous, after, advance, delta in zip(self.sorted_slots, self.sorted_slots[1:],
                                                   self.advance_slots, self.delta_slots):
            gate((advance,), (advance, self.one), ())
            gate((self.generator, self.one), (advance,), (delta,))
            gate((previous,), (self.one, delta), (after,))
        source = list(self.powers[:limit + 1])
        for old, new, _, gap, _, _ in self.query_slots:
            source.extend((old, new, gap))
        self.obligation = Obligation(1, tuple((i,) for i in source),
                                     tuple((i,) for i in self.sorted_slots))
        self.deterministic = tuple(constraints)
        self.circuit = ProductCircuit(field, cursor, (self.obligation,), self.deterministic)

    def advice(self, generator, comparisons, gaps=None):
        """Produce an assignment, possibly invalid, from integer clock hints.

        Optional gap hints permit adversarial correctness checks. No discrete
        logarithms are used and no promise of satisfiability is made here.
        """
        require(type(generator) is int and 0 <= generator < self.field.size, 'field generator')
        require(type(comparisons) is tuple and len(comparisons) == self.queries
                and all(type(row) is tuple and len(row) == 3
                        and all(type(x) is int for x in row)
                        and 0 <= row[0] <= self.limit and 0 <= row[1] <= self.limit
                        and row[2] in (0, 1) for row in comparisons), 'clock comparisons')
        if gaps is None:
            gaps = tuple(new - old if enabled and new > old else 1
                         for old, new, enabled in comparisons)
        require(type(gaps) is tuple and len(gaps) == self.queries
                and all(type(d) is int and 0 <= d <= self.limit for d in gaps), 'gap hints')
        values = [0] * self.early_size
        values[self.one], values[self.generator] = 1, generator

        inverse_targets = [(self.generator_inverse, generator)]
        for i in range(1, self.bound + 1):
            values[self.powers[i]] = self.field.mul(generator, values[self.powers[i - 1]])
            values[self.accumulators[i]] = self.field.mul(values[self.accumulators[i - 1]],
                                                          values[self.powers[i]] ^ 1)
        inverse_targets.append((self.accumulator_inverse, values[self.accumulators[-1]]))
        counts = [1] * (self.limit + 1)
        for indices, (a, b, bit), d in zip(self.query_slots, comparisons, gaps):
            old, new, enabled, gap, inverse, multiplied = indices
            values[old], values[new], values[enabled] = values[self.powers[a]], values[self.powers[b]], bit
            values[gap] = values[self.powers[d]]
            inverse_targets.append((inverse, values[gap] ^ 1))
            values[multiplied] = self.field.mul(values[old], values[gap])
            for exponent in (a, b, d):
                counts[exponent] += 1
        previous, position = 0, 0
        for exponent, count in enumerate(counts):
            for _ in range(count):
                values[self.sorted_slots[position]] = values[self.powers[exponent]]
                if position:
                    advance = exponent - previous
                    require(advance in (0, 1), 'honest table gap')
                    values[self.advance_slots[position - 1]] = advance
                    values[self.delta_slots[position - 1]] = self.field.mul(generator ^ 1, advance)
                previous, position = exponent, position + 1
        require(position == self.length, 'table length')
        # One actual inversion, rather than one per query. Zero targets keep
        # zero advice so that their failed inverse equations remain visible.
        nonzero = tuple((slot, value) for slot, value in inverse_targets if value)
        inverses = self.field.inverses(tuple(value for _, value in nonzero))
        for (slot, _), inverse in zip(nonzero, inverses):
            values[slot] = inverse
        return tuple(values)

    def witness(self, generator, comparisons, challenges, gaps=None):
        return self.circuit.witness(self.advice(generator, comparisons, gaps), challenges,
                                    ((self.generator, generator),))

    def accepts(self, generator, values, challenges):
        return self.circuit.accepts(values, challenges, ((self.generator, generator),))
