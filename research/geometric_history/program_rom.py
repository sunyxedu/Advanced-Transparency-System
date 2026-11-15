"""Fixed program tuples checked by a staged read-only lookup relation.

The full early assignment and sparse matrices are materialized. Query slots
must be the parent CPU's real instruction inputs, not an external token.
"""

from .counted_history import require
from .initialized_memory import grouped_order
from .phased_permutation import Constraint, Obligation, ProductCircuit


class ProgramROM:
    def __init__(self, field, program, queries):
        require(type(program) is tuple and 1 <= len(program) <= field.size
                and all(type(row) is tuple and len(row) == 2
                        and all(type(v) is int and 0 <= v < field.size for v in row)
                        for row in program), 'program field tuples')
        require(type(queries) is int and queries >= 0, 'program query count')
        self.field, self.program, self.queries = field, program, queries
        self.length, self.zero = len(program) + queries, 1
        cursor = 2

        def allocate(count):
            nonlocal cursor
            slots = tuple(range(cursor, cursor + count))
            cursor += count
            return slots

        self.constant_slots = tuple(allocate(3) for _ in program)
        self.query_slots = tuple(allocate(3) for _ in range(queries))
        self.group_slots = tuple(allocate(4) for _ in range(self.length))
        self.source_rows = tuple(row + (0,) for row in self.constant_slots)
        self.source_rows += tuple(row + (self.zero,) for row in self.query_slots)
        self.early_size, constraints = cursor, []

        def form(*indices):
            return tuple((i, 1) for i in indices)

        def gate(left, right, output=()):
            constraints.append(Constraint(form(*left), form(*right), form(*output)))
            return len(constraints) - 1

        gate((self.zero,), (0,))
        for address, (slots, values) in enumerate(zip(self.constant_slots, program)):
            for slot, value in zip(slots, (address,) + values):
                constraints.append(Constraint(((slot, 1),), ((0, 1),), ((0, value),)))
        self.first_marker_row = gate((self.group_slots[0][3], 0), (0,))
        for row in self.group_slots:
            gate((row[3],), (row[3], 0))
        self.inheritance_rows = tuple(tuple(gate((after[3], 0), (a, b))
                                           for a, b in zip(before[:3], after[:3]))
                                      for before, after in zip(self.group_slots, self.group_slots[1:]))
        self.deterministic = tuple(constraints)
        self.obligation = Obligation(4, self.source_rows, self.group_slots)
        self.circuit = ProductCircuit(field, cursor, (self.obligation,), self.deterministic)

    def advice(self, queries, order=None):
        require(type(queries) is tuple and len(queries) == self.queries
                and all(type(row) is tuple and len(row) == 3
                        and all(type(v) is int and 0 <= v < self.field.size for v in row)
                        for row in queries), 'program queries')
        if order is None:
            order = grouped_order(len(self.program), tuple(row[0] for row in queries))
        require(type(order) is tuple and len(order) == self.length
                and all(type(i) is int and 0 <= i < self.length for i in order), 'program group hints')
        values = [0] * self.early_size
        values[0] = 1
        for address, (slots, row) in enumerate(zip(self.constant_slots, self.program)):
            for slot, value in zip(slots, (address,) + row):
                values[slot] = value
        for slots, row in zip(self.query_slots, queries):
            for slot, value in zip(slots, row):
                values[slot] = value
        for slots, index in zip(self.group_slots, order):
            for slot, source in zip(slots, self.source_rows[index]):
                values[slot] = values[source]
        return tuple(values)

    def witness(self, queries, challenges, order=None):
        return self.circuit.witness(self.advice(queries, order), challenges)

    def accepts(self, values, challenges):
        return self.circuit.accepts(values, challenges)
