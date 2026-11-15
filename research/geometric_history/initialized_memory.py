"""Initialized auxiliary RAM as one staged sparse binary-field relation.

The source access wires are the interface to a parent CPU. This module does
not compile a CPU, authenticate raw bytes, or implement a succinct argument.
The full assignment and sparse matrices are materialized for exact checks.
"""

from .counted_history import require
from .geometric_clocks import ClockCircuit
from .phased_permutation import Constraint, Obligation, ProductCircuit


def grouped_order(cells, addresses):
    """Bucket chronological indices with O(cells+accesses) links and visits.

    Source indices 0,...,cells-1 are initialization records. No comparison
    sort, polynomial construction, or discrete logarithm is used.
    """
    require(type(cells) is int and cells >= 1, 'memory capacity')
    require(type(addresses) is tuple and all(type(a) is int and 0 <= a < cells
                                             for a in addresses), 'native address range')
    tails = list(range(cells))
    following = [-1] * (cells + len(addresses))
    for index, address in enumerate(addresses, cells):
        following[tails[address]] = index
        tails[address] = index
    order = []
    for address in range(cells):
        index = address
        while index != -1:
            order.append(index)
            index = following[index]
    return tuple(order)


class InitializedMemory:
    def __init__(self, field, cells, accesses, limbs=1):
        require(type(cells) is int and 1 <= cells <= field.size, 'memory capacity')
        require(type(accesses) is int and accesses >= 0, 'access count')
        require(type(limbs) is int and limbs >= 1, 'cell limb count')
        self.field, self.cells, self.accesses, self.limbs = field, cells, accesses, limbs
        self.length, self.width = cells + accesses, limbs + 4
        self.clock = ClockCircuit(field, max(1, accesses), self.length - 1)
        cursor = self.clock.early_size

        def allocate(count=1):
            nonlocal cursor
            out = tuple(range(cursor, cursor + count))
            cursor += count
            return out

        self.zero, = allocate()
        self.address_slots = allocate(cells)
        # Input blocks: address, write, value limbs. Clocks and initial flags
        # refer directly to constrained clock powers and the fixed zero wire.
        self.input_slots = tuple(allocate(limbs + 2) for _ in range(accesses))
        self.group_slots = tuple(allocate(self.width) for _ in range(self.length))
        self.early_size = cursor
        self.source_rows = tuple((address, 0, 0, 0) + (self.zero,) * limbs
                                 for address in self.address_slots)
        self.access_rows = tuple((row[0], self.clock.powers[t], row[1], self.zero) + row[2:]
                                 for t, row in enumerate(self.input_slots, 1))
        self.source_rows += self.access_rows
        constraints = list(self.clock.deterministic)

        def form(*indices):
            return tuple((i, 1) for i in indices)

        def gate(left, right, output=()):
            constraints.append(Constraint(form(*left), form(*right), form(*output)))
            return len(constraints) - 1

        gate((self.zero,), (0,))
        for address, slot in enumerate(self.address_slots):
            constraints.append(Constraint(((slot, 1),), ((0, 1),), ((0, address),)))
        for _, write, *_ in self.input_slots:
            gate((write,), (write, 0))
        gate((self.group_slots[0][3], 0), (0,))
        for _, clock, write, initial, *values in self.group_slots:
            gate((write,), (write, 0))
            gate((initial,), (initial, 0))
            gate((initial,), (write, 0))
            gate((initial,), (clock, 0))
            for value in values:
                gate((initial,), (value,))
        link_rows, read_rows = [], []
        for previous, current, query in zip(self.group_slots, self.group_slots[1:],
                                             self.clock.query_slots):
            old, new, enabled, *_ = query
            link_rows.extend((gate((old, previous[1]), (0,)),
                              gate((new, current[1]), (0,)),
                              gate((enabled, current[3], 0), (0,))))
            gate((current[3], 0), (current[0], previous[0]))
            for before, after in zip(previous[4:], current[4:]):
                read_rows.append(gate((current[2], 0), (before, after)))
        self.clock_link_rows, self.read_rows = tuple(link_rows), tuple(read_rows)
        self.deterministic = tuple(constraints)
        self.memory_obligation = Obligation(self.width, self.source_rows, self.group_slots)
        self.obligations = self.clock.obligation, self.memory_obligation
        self.circuit = ProductCircuit(field, cursor, self.obligations, self.deterministic)

    def advice(self, generator, trace, order=None):
        """Produce early advice; malformed semantics may yield a failed R1CS.

        Each access is (address, write_bit, value_limb_tuple). Explicit order
        hints may repeat or omit indices for adversarial checks. Default
        grouping requires genuine native addresses in the declared capacity.
        """
        require(type(trace) is tuple and len(trace) == self.accesses
                and all(type(row) is tuple and len(row) == 3
                        and type(row[0]) is int and 0 <= row[0] < self.field.size
                        and type(row[1]) is int and row[1] in (0, 1)
                        and type(row[2]) is tuple and len(row[2]) == self.limbs
                        and all(type(v) is int and 0 <= v < self.field.size for v in row[2])
                        for row in trace), 'memory trace shape')
        if order is None:
            order = grouped_order(self.cells, tuple(row[0] for row in trace))
        require(type(order) is tuple and len(order) == self.length
                and all(type(i) is int and 0 <= i < self.length for i in order), 'group hints')
        times = tuple(0 if i < self.cells else i - self.cells + 1 for i in order)
        comparisons = tuple((before, after, int(index >= self.cells))
                            for before, after, index in zip(times, times[1:], order[1:]))
        values = list(self.clock.advice(generator, comparisons))
        values.extend([0] * (self.early_size - len(values)))
        for address, slot in enumerate(self.address_slots):
            values[slot] = address
        for slots, (address, write, limbs) in zip(self.input_slots, trace):
            for slot, value in zip(slots, (address, write) + limbs):
                values[slot] = value
        for slots, index in zip(self.group_slots, order):
            for slot, source in zip(slots, self.source_rows[index]):
                values[slot] = values[source]
        return tuple(values)

    def public_inputs(self, generator):
        return ((self.clock.generator, generator),)

    def witness(self, generator, trace, challenges, order=None):
        return self.circuit.witness(self.advice(generator, trace, order), challenges,
                                    self.public_inputs(generator))

    def accepts(self, generator, values, challenges):
        return self.circuit.accepts(values, challenges, self.public_inputs(generator))
