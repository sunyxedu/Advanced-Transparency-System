"""Lane-uniform Beneš R1CS with actual adjacent-lane links.

This is an explicit component circuit. It is not the complete raw verifier,
a cryptographic hash implementation, or a succinct-argument backend.
"""

from dataclasses import dataclass

from .counted_history import require
from .deterministic_routing import switch_count


def depth(size):
    require(type(size) is int and size >= 2 and size & (size - 1) == 0,
            'circuit lane count')
    return size.bit_length() - 1


def paired_bits(size):
    k = depth(size)
    return tuple(range(k)) + tuple(range(k - 2, -1, -1))


def flat_controls(size, controls):
    """Convert the existing recursive configuration without re-solving it."""
    k = depth(size)
    require(type(controls) is tuple and len(controls) == switch_count(size)
            and all(type(b) is int and b in (0, 1) for b in controls),
            'routing controls')
    rows = [[None] * size for _ in range(2 * k - 1)]
    cursor = 0

    def layer(n, bit, low, stage):
        nonlocal cursor
        for i in range(n // 2):
            lane = ((2 * i) << bit) | low
            require(rows[stage][lane] is None, 'duplicate stage control')
            rows[stage][lane] = rows[stage][lane ^ (1 << bit)] = controls[cursor]
            cursor += 1

    def visit(n, bit, low):
        layer(n, bit, low, bit)
        if n == 2:
            return
        visit(n // 2, bit + 1, low)
        visit(n // 2, bit + 1, low | (1 << bit))
        layer(n, bit, low, 2 * k - 2 - bit)

    visit(size, 0, 0)
    require(cursor == len(controls) and all(b is not None for row in rows for b in row),
            'incomplete stage conversion')
    return tuple(tuple(row) for row in rows)


def route_stages(items, controls):
    stages = [tuple(items)]
    flat = flat_controls(len(items), controls)
    for bit, row in zip(paired_bits(len(items)), flat):
        before = stages[-1]
        stages.append(tuple(before[t ^ (row[t] << bit)] for t in range(len(items))))
    return tuple(stages), flat


@dataclass(frozen=True)
class Slot:
    row: int
    column: int
    mode: str = 'same'
    bit: int = 0
    mask: str = 'all'
    coefficient: int = 1

    def at(self, lane, size):
        if self.mode == 'same':
            target = lane
        elif self.mode == 'xor':
            target = lane ^ (1 << self.bit)
        elif self.mode == 'next':
            target = (lane + 1) % size
        elif self.mode == 'prev':
            target = (lane - 1) % size
        else:
            raise ValueError('lane map')
        enabled = {'all': True, 'not_last': lane != size - 1,
                   'not_first': lane != 0}[self.mask]
        return self.row, target, self.column, self.coefficient if enabled else 0


@dataclass(frozen=True)
class RoutingCircuit:
    size: int
    width: int
    side: int
    real_rows: int
    matrices: tuple
    states: tuple
    controls: tuple
    accumulator: int
    previous: int

    @property
    def k(self):
        return self.size.bit_length() - 1

    def address(self, lane, wire):
        return lane | (wire << self.k)

    def expand(self):
        """Explicit matrix entries, also retaining injective zero padding."""
        result = []
        for matrix in self.matrices:
            entries = {}
            for lane in range(self.size):
                for local, slot in enumerate(matrix):
                    row, target, column, a = slot.at(lane, self.size)
                    entries[self.address(lane, local)] = (
                        self.address(lane, row), self.address(target, column), a)
            result.append(entries)
        return tuple(result)

    def accepts(self, field, values, public):
        count = self.size * self.side
        if len(values) != count or any(type(x) is not int or not 0 <= x < field.size
                                       for x in values):
            return False
        if any(not 0 <= pos < count or values[pos] != value for pos, value in public.items()):
            return False
        products = []
        for matrix in self.matrices:
            out = [0] * count
            for lane in range(self.size):
                for slot in matrix:
                    row, target, column, a = slot.at(lane, self.size)
                    if a:
                        value = values[self.address(target, column)]
                        out[self.address(lane, row)] ^= value if a == 1 else field.mul(a, value)
            products.append(out)
        return all(field.mul(a, b) == c for a, b, c in zip(*products))

    def witness(self, items, controls):
        require(len(items) == self.size and all(len(x) == self.width for x in items),
                'record dimensions')
        stages, flat = route_stages(items, controls)
        values = [0] * (self.side * self.size)
        running = 0
        for lane in range(self.size):
            values[self.address(lane, 0)] = 1
            values[self.address(lane, self.accumulator)] = running
            values[self.address(lane, self.previous)] = stages[-1][lane - 1][0] if lane else 0
            running ^= items[lane][0]
            for j, wires in enumerate(self.states):
                for a, wire in enumerate(wires):
                    values[self.address(lane, wire)] = stages[j][lane][a]
            for j, wire in enumerate(self.controls):
                values[self.address(lane, wire)] = flat[j][lane]
        # Component test pins the chain origins; real public IO is separate.
        public = {self.address(0, 0): 1, self.address(0, self.accumulator): 0,
                  self.address(0, self.previous): 0}
        return values, public


def build_circuit(size, width):
    k = depth(size)
    require(type(width) is int and width > 0, 'record width')
    stages = 2 * k - 1
    states = tuple(tuple(2 + j * width + a for a in range(width)) for j in range(stages + 1))
    controls = tuple(2 + (stages + 1) * width + j for j in range(stages))
    previous = controls[-1] + 1
    matrices = [[], [], []]
    rows = 0

    def add(a, b, c):
        nonlocal rows
        for matrix, terms in zip(matrices, (a, b, c)):
            for term in terms:
                matrix.append(Slot(rows, *term))
        rows += 1

    for j, bit in enumerate(paired_bits(size)):
        control = controls[j]
        add([(control,)], [(control,), (0,)], [])
        add([(control,), (control, 'xor', bit)], [(0,)], [])
        for a in range(width):
            before, after = states[j][a], states[j + 1][a]
            add([(before,), (before, 'xor', bit)], [(control,)], [(before,), (after,)])
    # Actual integer-neighbor wiring. Disable cyclic links at the boundaries.
    add([(0, 'same', 0, 'not_last'), (0, 'next', 0, 'not_last')], [(0,)], [])
    add([(1, 'same', 0, 'not_last'), (states[0][0], 'same', 0, 'not_last'),
         (1, 'next', 0, 'not_last')], [(0,)], [])
    add([(previous, 'same', 0, 'not_first'),
         (states[-1][0], 'prev', 0, 'not_first')], [(0,)], [])
    side = 1 << (max(previous + 1, rows + 1, *(len(m) for m in matrices)) - 1).bit_length()
    for matrix in matrices:
        matrix.extend(Slot(rows, i, coefficient=0) for i in range(side - len(matrix)))
    return RoutingCircuit(size, width, side, rows, tuple(tuple(m) for m in matrices),
                          states, controls, 1, previous)
