"""Verify native source edits with fixed CRT slot bases while keeping all historic column primes."""

from struct import pack

import clocked_crt_vector as rotating
from crt_fixed_basis import Reader, Table
import external_prefix_caps as caps
from historical_point_vector import Pin
from packed_digit_runs import require
from vindex_history import digest, uint


class Suite(rotating.Suite):
    def __init__(self, scope, depth, fixed):
        require(isinstance(fixed, (Reader, Table)), "invalid fixed CRT public setup")
        super().__init__(scope, depth, fixed.products)
        self.fixed = fixed if isinstance(fixed, Table) else None
        self.fixed_reader = fixed.reader if self.fixed else fixed
        self.context = caps.hashed(b'CRT-fixed-vector1', scope, self.fixed_reader.identity, pack('>B', depth))
        self._defaults = [Pin(0, caps.hashed(b'CRT-empty1', self.context))]

    def detached(self):
        result = Suite(self.source_scope, self.depth, self.fixed_reader.detached())
        # These at most k+1 defaults are part of the authenticated source genesis.
        result._defaults = list(self.defaults)
        return result

    def page_root(self, level, version, cells):
        require(self.fixed is not None, "native CRT page construction needs the reproducible basis table")
        return self.fixed.root([self.message(level, d, child) for d, child in enumerate(cells)]), None

    def original_root(self, level, digit, value, witness):
        m = self.message(level, digit, value)
        q = self.prime(digit, 0)
        n = self.group.modulus
        return self.group.wire(pow(self.group.unit(witness), q, n) * pow(self.group.base, m, n))

    def evaluate(self, pin, index, old_value, packet, new_value=None):
        require(isinstance(pin, Pin) and uint(pin.version) and uint(index) and index < self.capacity and digest(old_value)
                and (new_value is None or digest(new_value)), "invalid fixed CRT point")
        parts = caps.decode(packet)
        tag = b'CRT-fixedR1' if new_value is None else b'CRT-fixedW1'
        require(type(parts) is list and len(parts) == 2 and parts[0] == tag and type(parts[1]) is list
                and len(parts[1]) == self.depth, "invalid fixed CRT proof")
        old, new = Pin(0, old_value), None if new_value is None else Pin(0, new_value)
        for level, item in enumerate(parts[1], 1):
            require(type(item) is list and len(item) == (2 if new is None else 3) and uint(item[0]), "bad fixed CRT page")
            digit, index = index % self.radix, index // self.radix
            root = self.original_root(level, digit, old, item[1])
            version = item[0]
            if new is not None:
                require(uint(version+1), "fixed CRT page capacity exhausted")
                base = self.fixed_reader.basis(digit, item[2])
                difference = self.message(level, digit, new) - self.message(level, digit, old)
                value = self.group.unit(root) * pow(base, difference, self.group.modulus)
                new = Pin(version+1, self.group.wire(value))
            old = Pin(version, root)
        require(old == pin, "fixed CRT proof differs from the original source")
        return old if new is None else new


class Archive(rotating.Archive):
    def open(self, pin, index):
        leaf, path = self._path(pin, index)
        s, receipts = self.suite, []
        for level, _, digit, head, cells in path:
            values = [s.message(level, i, cell) for i, cell in enumerate(cells)]
            receipts.append([head.version, s.fixed.member(digit, values)])
        return leaf, caps.encode([b'CRT-fixedR1', receipts])

    def write(self, index, expected, value):
        require(digest(expected) and digest(value), "malformed fixed CRT edit")
        s, leaf = self.suite, Pin(0, value)
        before, path = self._path(self.pin, index)
        require(before == expected and uint(self.pin.version+1), "stale fixed CRT point")
        receipts, staged = [], []
        for level, page_id, digit, head, cells in path:
            messages = [s.message(level, i, cell) for i, cell in enumerate(cells)]
            witness = s.fixed.member(digit, messages)
            receipts.append([head.version, witness, s.fixed.evidence(digit)])
            diff = s.message(level, digit, leaf) - messages[digit]
            base = s.group.unit(s.fixed.bases[digit])
            root = s.group.wire(s.group.unit(head.root) * pow(base, diff, s.group.modulus))
            staged.append((level, page_id, digit, leaf, root))
            leaf = Pin(head.version+1, root)
        packet = caps.encode([b'CRT-fixedW1', receipts])
        for level, page_id, digit, child, root in staged:
            key = level, page_id
            if self._undo is not None and key not in self._undo:
                self._undo[key] = len(self.pages[key].changes) if key in self.pages else None
            if key not in self.pages:
                self.pages[key] = rotating.Page(s, level)
            self.pages[key].replace(digit, child, root)
        self.pin = leaf
        self.edits.append(index)
        return packet
