"""Versioned fixed-radix point array with matched hash and strong-RSA page openings."""

from dataclasses import dataclass
from contextlib import contextmanager
from struct import pack

import external_prefix_caps as caps
from packed_digit_runs import require
from signed_run_support import SignedVector, challenge
from vindex_history import digest, uint


@dataclass(frozen=True, slots=True)
class Pin:
    version: int
    root: bytes

    def encoding(self):
        return pack('>Q', self.version) + self.root


class Suite:
    def __init__(self, scope, radix, depth, group=None, *, prime_bits=128):
        require(type(scope) is bytes and type(radix) is int and 2 <= radix < 1 << 32
                and radix.bit_count() == 1 and type(depth) is int and depth >= 1
                and depth * (radix.bit_length() - 1) <= 63, "invalid point vector shape")
        require(group is None or isinstance(group, SignedVector) and type(prime_bits) is int
                and 64 <= prime_bits <= min(512, group.modulus.bit_length() // 2 - 4),
                "invalid signed point vector parameters")
        self.radix, self.depth, self.group, self.prime_bits = radix, depth, group, prime_bits
        self.shift = radix.bit_length() - 1
        self.capacity = 1 << (depth * self.shift)
        mode = b'hash' if group is None else group.identity + pack('>H', prime_bits)
        self.context = caps.hashed(b'HPV-suit1', scope, pack('>IB', radix, depth), mode)
        self._defaults = [Pin(0, caps.hashed(b'HPV-nil1', self.context))]
        self._empty_pages = [None]
        self._suffix = {}

    def _prepare_genesis(self):
        for level in range(len(self._defaults), self.depth + 1):
            page = PreparedPage(self, level, [self._defaults[-1]] * self.radix)
            self._empty_pages.append(page)
            self._defaults.append(Pin(0, page.root))

    @property
    def defaults(self):
        self._prepare_genesis()
        return self._defaults

    @property
    def empty_pages(self):
        self._prepare_genesis()
        return self._empty_pages

    def empty_suffix(self, level, start):
        """RSA default-page cofactor after an implicit dense prefix."""
        if level not in self._suffix:
            factors = self.empty_pages[level].labels
            values = [self.group.base] * (self.radix + 1)
            for digit in range(self.radix - 1, -1, -1):
                values[digit] = pow(values[digit + 1], factors[digit], self.group.modulus)
            self._suffix[level] = values
        return self._suffix[level][start]

    def label(self, level, digit, value):
        wire = caps.frame(b'HPV-cell1', (self.context, pack('>BI', level, digit), value.encoding()))
        if self.group is None:
            return caps.hashed(b'HPV-leaf1', wire)
        prime = challenge(wire, self.prime_bits)
        require(prime != 3, "point representative generation exhausted")
        return prime

    def join(self, left, right):
        return caps.hashed(b'HPV-pair1', self.context, left, right)

    def local_root(self, digit, tag, evidence):
        if self.group is not None:
            witness = self.group.unit(evidence)
            return self.group.wire(pow(witness, tag, self.group.modulus))
        require(type(evidence) is list and len(evidence) == self.shift and all(map(digest, evidence)),
                "invalid binary page path")
        for sibling in evidence:
            tag = self.join(sibling, tag) if digit % 2 else self.join(tag, sibling)
            digit //= 2
        return tag

    def evaluate(self, pin, index, old_value, packet, new_value=None):
        """Check a read under the exact supplied root or verify and derive its point replacement."""
        require(isinstance(pin, Pin) and uint(pin.version) and uint(index) and index < self.capacity
                and digest(old_value) and (new_value is None or digest(new_value)), "invalid vector operation")
        path = caps.decode(packet)
        require(type(path) is list and len(path) == self.depth, "invalid vector proof depth")
        before = Pin(0, old_value)
        after = Pin(0, new_value) if new_value is not None else None
        for level, item in enumerate(path, 1):
            require(type(item) is list and len(item) == 2 and uint(item[0]), "invalid local page version")
            version, local = item
            digit, index = index % self.radix, index // self.radix
            before = Pin(version, self.local_root(digit, self.label(level, digit, before), local))
            if after is not None:
                require(uint(version + 1), "point version capacity exhausted")
                after = Pin(version + 1, self.local_root(digit, self.label(level, digit, after), local))
        require(before == pin, "point proof differs from the original vector head")
        return after if after is not None else before


class PreparedPage:
    def __init__(self, suite, level, cells):
        self.suite, self.level, self.cells = suite, level, cells
        self.labels = [suite.label(level, i, value) for i, value in enumerate(cells)]
        if suite.group is None:
            self.nodes = [None] * suite.radix + self.labels.copy()
            for i in range(suite.radix - 1, 0, -1):
                self.nodes[i] = suite.join(self.nodes[2*i], self.nodes[2*i+1])
            self.root = self.nodes[1]
        else:
            value = suite.group.base
            for prime in self.labels:
                value = pow(value, prime, suite.group.modulus)
            self.root = suite.group.wire(value)

    def copy(self):
        result = object.__new__(PreparedPage)
        result.suite, result.level, result.root = self.suite, self.level, self.root
        result.cells, result.labels = self.cells.copy(), self.labels.copy()
        if self.suite.group is None:
            result.nodes = self.nodes.copy()
        return result

    def opening(self, digit):
        group = self.suite.group
        if group is not None:
            witness = group.base
            for i, prime in enumerate(self.labels):
                if i != digit:
                    witness = pow(witness, prime, group.modulus)
            return group.wire(witness)
        node = self.suite.radix + digit
        siblings = []
        while node > 1:
            siblings.append(self.nodes[node ^ 1])
            node //= 2
        return siblings

    def replace(self, digit, new, tag, root):
        self.cells[digit], self.labels[digit] = new, tag
        if self.suite.group is None:
            node = self.suite.radix + digit
            self.nodes[node] = tag
            while node > 1:
                node //= 2
                self.nodes[node] = self.suite.join(self.nodes[2*node], self.nodes[2*node+1])
        self.root = root


class PageHistory:
    def __init__(self, suite, level):
        self.suite, self.level = suite, level
        self.current = suite.empty_pages[level].copy()
        self.changes = []
        self.snapshots = [None]
        self.heads = [self.current.root]

    def at(self, version):
        require(uint(version) and version <= len(self.changes), "unknown point page version")
        if version == len(self.changes):
            return self.current
        if not version:
            return self.suite.empty_pages[self.level]
        number, tail = divmod(version, self.suite.radix)
        base = self.snapshots[number]
        cells = list(base) if base is not None else self.suite.empty_pages[self.level].cells.copy()
        for digit, value in self.changes[version - tail:version]:
            cells[digit] = value
        return PreparedPage(self.suite, self.level, cells)

    def replace(self, digit, value, tag, root):
        self.current.replace(digit, value, tag, root)
        self.changes.append((digit, value))
        self.heads.append(root)
        if len(self.changes) % self.suite.radix == 0:
            self.snapshots.append(tuple(self.current.cells))


class Archive:
    def __init__(self, suite):
        self.suite = suite
        self.pages = {}
        self.pin = suite.defaults[-1]
        self.edits = []
        self._undo = None

    @contextmanager
    def transaction(self):
        require(self._undo is None, "nested point vector transaction")
        original = self.pin
        boundary = len(self.edits)
        self._undo = {}
        try:
            yield
        except BaseException:
            for key, version in self._undo.items():
                if version is None:
                    self.pages.pop(key, None)
                else:
                    page = self.pages[key]
                    page.current = page.at(version).copy()
                    del page.changes[version:]
                    del page.heads[version+1:]
                    del page.snapshots[1 + version // self.suite.radix:]
            self.pin = original
            del self.edits[boundary:]
            raise
        finally:
            self._undo = None

    def _path(self, pin, index):
        s = self.suite
        require(uint(index) and index < s.capacity and isinstance(pin, Pin), "unknown original point")
        walk = []
        for level in range(s.depth, 0, -1):
            page_id = index >> (level * s.shift)
            digit = (index >> ((level - 1) * s.shift)) % s.radix
            history = self.pages.get((level, page_id))
            page = history.at(pin.version) if history is not None else s.empty_pages[level]
            require(pin.root == page.root and (history is not None or pin.version == 0), "wrong stored page head")
            walk.append((level, page_id, digit, pin.version, page.opening(digit)))
            pin = page.cells[digit]
        require(pin.version == 0, "invalid leaf version")
        walk.reverse()
        return pin.root, walk

    def open(self, pin, index):
        leaf, walk = self._path(pin, index)
        return leaf, caps.encode([[version, proof] for _, _, _, version, proof in walk])

    def write(self, index, expected, value):
        require(digest(expected) and digest(value), "malformed point value")
        leaf, walk = self._path(self.pin, index)
        require(leaf == expected and uint(self.pin.version + 1), "stale point replacement")
        next_pin = Pin(0, value)
        staged = []
        for level, page_id, digit, version, local in walk:
            tag = self.suite.label(level, digit, next_pin)
            root = self.suite.local_root(digit, tag, local)
            staged.append((level, page_id, digit, next_pin, tag, root))
            next_pin = Pin(version + 1, root)
        for level, page_id, digit, value, tag, root in staged:
            key = level, page_id
            if self._undo is not None and key not in self._undo:
                self._undo[key] = len(self.pages[key].changes) if key in self.pages else None
            if key not in self.pages:
                self.pages[key] = PageHistory(self.suite, level)
            self.pages[key].replace(digit, value, tag, root)
        self.pin = next_pin
        self.edits.append(index)
        return caps.encode([[version, local] for _, _, _, version, local in walk])
