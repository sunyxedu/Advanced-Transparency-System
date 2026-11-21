"""A time-independent CRT row basis that supplies each column's exact integer quotient power."""

from struct import pack

import external_prefix_caps as caps
from crt_epoch_registry import PublicSchedule, Reader as ProductReader, Registry, batch_quotients
from lifetime_quotients import all_witnesses, product
from packed_digit_runs import require


def rational_floor(terms):
    level = list(terms)
    if not level:
        return 0
    while len(level) > 1:
        higher = []
        for i in range(0, len(level)-1, 2):
            a, b = level[i]
            c, d = level[i+1]
            higher.append((a*d + c*b, b*d))
        if len(level) % 2:
            higher.append(level[-1])
        level = higher
    return level[0][0] // level[0][1]


def basis_factor(reader, digit, value):
    return reader.schedule.entry_factor(caps.frame(b'CRT-basis-entry1', (reader.identity, pack('>I', digit))), value)


class Reader:
    def __init__(self, products, basis_root):
        s = products.schedule
        s.group.unit(basis_root)
        self.products, self.basis_root = products, basis_root
        self.identity = caps.hashed(b'CRT-fixed-pin1', products.identity, basis_root)

    def detached(self):
        s = self.products.schedule
        schedule = PublicSchedule(s.group, s.radix, s.challenge_bits)
        return Reader(ProductReader(schedule, self.products.root), self.basis_root)

    def basis(self, digit, packet):
        s = self.products.schedule
        require(type(digit) is int and 0 <= digit < s.radix and type(packet) is list and len(packet) == 2,
                "missing authenticated fixed slot basis")
        value, w = packet
        raw, member = s.group.unit(value), s.group.unit(w)
        factor = basis_factor(self.products, digit, value)
        require(s.group.wire(pow(member, factor, s.group.modulus)) == self.basis_root, "different public slot basis")
        return raw


class Table:
    def __init__(self, products):
        require(isinstance(products, Registry), "expected validated public coordinate registry")
        self.products = products
        schedule = products.schedule
        group, b = schedule.group, schedule.radix
        row_products = [product(row) for row in products.primes]
        modulus = product(row_products)
        self.bases, self.native, self.column_parts = [], [], []
        first_coordinates = [row[0] for row in products.primes]
        for i, row in enumerate(row_products):
            outside = modulus // row
            basis = outside * pow(outside, -1, row)
            self.bases.append(group.wire(pow(group.base, basis, group.modulus)))
            direct = batch_quotients(group, basis, first_coordinates)
            require(all(r == int(i == j) for j, (_, r) in enumerate(direct)), "incorrect fixed slot basis")
            self.native.append([group.unit(w) for w, _ in direct])
            columns = batch_quotients(group, basis, products.columns)
            self.column_parts.append([group.unit(w) for w, _ in columns])
        self.weights = []
        for t, column in enumerate(products.columns):
            self.weights.append([pow(column // products.primes[i][t], -1, products.primes[i][t]) for i in range(b)])
        factors = {i: basis_factor(products.reader, i, value) for i, value in enumerate(self.bases)}
        require(len(set(factors.values())) == len(factors), "public basis tag collision")
        root = group.base
        for p in factors.values():
            root = pow(root, p, group.modulus)
        self.reader = Reader(products.reader, group.wire(root))
        self.witnesses = all_witnesses(group, factors)

    def evidence(self, digit):
        return [self.bases[digit], self.witnesses[digit]]

    def _weighted(self, bases, messages):
        group = self.products.schedule.group
        total = 1
        for base, m in zip(bases, messages, strict=True):
            total = total * pow(base, m, group.modulus) % group.modulus
        return total

    def root(self, messages):
        group = self.products.schedule.group
        return group.wire(self._weighted((group.unit(b) for b in self.bases), messages))

    def member(self, digit, messages):
        group = self.products.schedule.group
        return group.wire(self._weighted((row[digit] for row in self.native), messages))

    def column_quotient(self, time, messages):
        group = self.products.schedule.group
        carry = rational_floor((d * m, self.products.primes[i][time])
                               for i, (d, m) in enumerate(zip(self.weights[time], messages, strict=True)))
        lifted = self._weighted((row[time] for row in self.column_parts), messages)
        return group.wire(lifted * pow(group.base, carry, group.modulus))
