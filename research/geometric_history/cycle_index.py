"""Exact compact index for cycle-major regular sparse matrices.

The canonical public matrix profile remains a caller obligation. This
implements interpolation and traversal, not a circuit authentication policy.
"""

from dataclasses import dataclass

from .counted_history import require
from .routing_index import Coset, extend, linearized_value


@dataclass(frozen=True)
class CycleSlot:
    row: int
    column: int
    mode: str = 'same'
    bit: int = 0
    mask: str = 'all'
    coefficient: int = 1


def slot_at(slot, cycle, count):
    if slot.mode == 'same':
        target = cycle
    elif slot.mode == 'xor':
        target = cycle ^ (1 << slot.bit)
    elif slot.mode == 'next':
        target = (cycle + 1) % count
    elif slot.mode == 'prev':
        target = (cycle - 1) % count
    else:
        raise ValueError('cycle map')
    enabled = {'all': True, 'first': cycle == 0, 'last': cycle == count - 1,
               'not_first': cycle != 0, 'not_last': cycle != count - 1}[slot.mask]
    return slot.row, target, slot.column, slot.coefficient if enabled else 0


class CycleSubspaces:
    def __init__(self, field, k, ell):
        self.field, self.k, self.ell = field, k, ell
        self.eta = [0] * k
        self.derivative = [1] * (k + 1)
        coefficients = (1,)
        for r in range(k - 1, -1, -1):
            coefficients, self.eta[r] = extend(field, coefficients, 1 << (ell + r))
            self.derivative[r] = field.mul(self.eta[r], self.derivative[r + 1])
        local_images = [linearized_value(field, coefficients, 1 << j) for j in range(ell)]
        self.images = [0]
        for value in local_images:
            self.images += [x ^ value for x in self.images]
        self.extension = []
        self.derivative_k = self.derivative[0]
        for j in range(ell):
            coefficients, eta = extend(field, coefficients, 1 << j)
            self.extension.append(eta)
            self.derivative_k = field.mul(eta, self.derivative_k)
        self.inverse_derivative = field.inv(self.derivative_k)
        self.scale = [field.mul(x, self.inverse_derivative) for x in self.derivative]

    def suffix_values(self, x):
        values = [0] * (self.k + 1)
        values[self.k] = x
        for r in range(self.k - 1, -1, -1):
            z = values[r + 1]
            values[r] = self.field.mul(z, z) ^ self.field.mul(self.eta[r], z)
        return values

    def full_value(self, suffix):
        value = suffix[0]
        for eta in self.extension:
            value = self.field.mul(value, value) ^ self.field.mul(eta, value)
        return value


class CycleIndex:
    def __init__(self, field, cycles, slots):
        side = len(slots)
        require(type(cycles) is int and cycles >= 2 and cycles & (cycles - 1) == 0,
                'cycle count')
        require(side >= 2 and side & (side - 1) == 0, 'local side')
        self.field, self.cycles, self.slots, self.side = field, cycles, tuple(slots), side
        self.k, self.ell = cycles.bit_length() - 1, side.bit_length() - 1
        require(self.k + self.ell < field.bits, 'index field capacity')
        self.size = cycles * side
        self.nested = CycleSubspaces(field, self.k, self.ell)
        self.cosets, columns, rows = [], [[] for _ in slots], [[] for _ in slots]
        offset_values = {0: [0] * (self.k + 1)}
        for s, slot in enumerate(self.slots):
            require(type(slot.row) is int and type(slot.column) is int
                    and 0 <= slot.row < side and 0 <= slot.column < side, 'local label')
            require(type(slot.coefficient) is int and 0 <= slot.coefficient < field.size,
                    'matrix coefficient')
            require(slot.mask in ('all', 'first', 'last', 'not_first', 'not_last'), 'mask')
            require(slot.mode in ('same', 'xor', 'next', 'prev'), 'cycle map')
            require(slot.mode != 'xor' or (type(slot.bit) is int and 0 <= slot.bit < self.k),
                    'xor bit')
            if slot.coefficient:
                columns[slot.column].append(slot)
                rows[slot.row].append(slot)
            if slot.mode in ('same', 'xor') and slot.mask == 'all':
                parts = [(0, 0)]
                base_values = None
            else:
                backward = slot.mode == 'prev' or slot.mask in ('first', 'not_first')
                require((backward and slot.mode in ('prev', 'same')
                         and slot.mask in ('all', 'first', 'not_first'))
                        or (not backward and slot.mode in ('next', 'same')
                            and slot.mask in ('all', 'last', 'not_last')),
                        'unsupported crossing mask')
                parts = [(j + 1, 1 << j if backward else (1 << j) - 1)
                         for j in range(self.k)]
                parts.append((self.k, 0 if backward else cycles - 1))
                base_values = self.nested.suffix_values(s)
            for suffix, cycle in parts:
                offset = self.address(cycle, s)
                if cycle not in offset_values:
                    offset_values[cycle] = self.nested.suffix_values(cycle << self.ell)
                alpha = (self.nested.images[s] if base_values is None
                         else base_values[suffix] ^ offset_values[cycle][suffix])
                row, target, column, value = slot_at(slot, cycle, cycles)
                rho = s ^ row
                gamma = (s ^ column) ^ ((cycle ^ target) << self.ell)
                scale = self.nested.scale[suffix]
                normalized = field.mul(value, self.nested.inverse_derivative)
                weights = (field.mul(gamma, scale), field.mul(rho, scale),
                           field.mul(normalized, scale))
                self.cosets.append(Coset(suffix, offset, alpha, rho, gamma, value, weights))
        self.columns = tuple(tuple(group) for group in columns)
        self.rows = tuple(tuple(group) for group in rows)

    def address(self, cycle, local):
        return (cycle << self.ell) | local

    def entry(self, index):
        require(type(index) is int and 0 <= index < self.size, 'index point')
        cycle, local = index >> self.ell, index & (self.side - 1)
        row, target, column, value = slot_at(self.slots[local], cycle, self.cycles)
        return self.address(cycle, row), self.address(target, column), value

    def entries(self):
        for i in range(self.size):
            yield self.entry(i)

    def table(self, index):
        row, column, value = self.entry(index)
        return column, row, self.field.mul(value, self.nested.inverse_derivative)

    def evaluate(self, x):
        require(type(x) is int and 0 <= x < self.field.size, 'field point')
        if x < self.size:
            return self.table(x)
        suffix = self.nested.suffix_values(x)
        numerator = self.nested.full_value(suffix)
        inverses = self.field.inverses([suffix[p.suffix] ^ p.alpha for p in self.cosets])
        out = [x, x, 0]
        for part, inverse in zip(self.cosets, inverses):
            indicator = self.field.mul(numerator, inverse)
            for j in range(3):
                out[j] ^= self.field.mul(part.weights[j], indicator)
        return tuple(out)

    def column_entries(self, column):
        require(type(column) is int and 0 <= column < self.size, 'column')
        target, wire = column >> self.ell, column & (self.side - 1)
        for slot in self.columns[wire]:
            if slot.mode == 'same':
                cycle = target
            elif slot.mode == 'xor':
                cycle = target ^ (1 << slot.bit)
            elif slot.mode == 'next':
                cycle = (target - 1) % self.cycles
            else:
                cycle = (target + 1) % self.cycles
            row, mapped, _, value = slot_at(slot, cycle, self.cycles)
            require(mapped == target, 'inverse cycle map')
            if value:
                yield self.address(cycle, row), value
