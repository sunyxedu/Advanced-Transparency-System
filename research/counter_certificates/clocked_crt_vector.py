"""Exact point roots with rotating public CRT primes, and full verification of each original update."""

from struct import pack

import external_prefix_caps as caps
from crt_epoch_registry import PublicSchedule, Reader, Registry, combine
from historical_point_vector import Archive as VersionedArchive, Pin
from packed_digit_runs import require
from vindex_history import digest, uint


class Suite:
    def __init__(self, scope, depth, public):
        require(type(scope) is bytes and isinstance(public, (Reader, Registry)), "invalid CRT page setup")
        self.registry = public if isinstance(public, Registry) else None
        self.source_scope = scope
        self.reader = public.reader if self.registry is not None else public
        self.schedule = self.reader.schedule
        self.group, self.radix, self.depth = self.schedule.group, self.schedule.radix, depth
        self.shift = self.radix.bit_length()-1
        require(type(depth) is int and depth > 0 and self.shift * depth <= 63, "invalid CRT vector height")
        self.capacity = 1 << (self.shift * depth)
        self.context = caps.hashed(b'CRT-vector1', scope, self.reader.identity, pack('>B', depth))
        self._defaults = [Pin(0, caps.hashed(b'CRT-empty1', self.context))]

    def detached(self):
        schedule = PublicSchedule(self.group, self.radix, self.schedule.challenge_bits)
        return Suite(self.source_scope, self.depth, Reader(schedule, self.reader.root))

    @property
    def defaults(self):
        for level in range(len(self._defaults), self.depth+1):
            cells = [self._defaults[-1]] * self.radix
            self._defaults.append(Pin(0, self.page_root(level, 0, cells)[0]))
        return self._defaults

    def time(self, version):
        return (version-1) % self.radix

    def prime(self, digit, time):
        return self.registry.primes[digit][time] if self.registry is not None else self.schedule.coordinate(digit, time)

    def message(self, level, digit, child):
        return int.from_bytes(caps.hashed(b'CRT-child1', self.context, pack('>BI', level, digit), child.encoding()), 'big')

    def page_root(self, level, version, cells):
        t = self.time(version)
        exp, _ = combine((self.message(level, i, child), self.prime(i, t)) for i, child in enumerate(cells))
        return self.group.wire(pow(self.group.base, exp, self.group.modulus)), exp

    def child(self, level, encoded):
        require(type(encoded) is list and len(encoded) == 2 and uint(encoded[0]), "malformed original CRT child")
        version, root = encoded
        if level == 0:
            require(version == 0 and digest(root), "invalid original CRT leaf")
        else:
            self.group.unit(root)
        return Pin(version, root)

    def evaluate(self, pin, index, old_value, packet, new_value=None):
        require(isinstance(pin, Pin) and uint(pin.version) and uint(index) and index < self.capacity and digest(old_value)
                and (new_value is None or digest(new_value)), "invalid original CRT point operation")
        v = caps.decode(packet)
        tag = b'CRT-read1' if new_value is None else b'CRT-write1'
        require(type(v) is list and len(v) == 2 and v[0] == tag and type(v[1]) is list and len(v[1]) == self.depth,
                "incorrect CRT update or read proof")
        old, new = Pin(0, old_value), None if new_value is None else Pin(0, new_value)
        for level, entry in enumerate(v[1], 1):
            require(type(entry) is list and len(entry) == 2 and uint(entry[0]), "invalid CRT page version")
            version, evidence = entry
            digit, index = index % self.radix, index // self.radix
            if new is None:
                m, p = self.message(level, digit, old), self.prime(digit, self.time(version))
                w, n = self.group.unit(evidence), self.group.modulus
                old = Pin(version, self.group.wire(pow(w, p, n) * pow(self.group.base, m, n)))
            else:
                require(uint(version+1), "CRT page version overflow")
                if version == 0:
                    require(evidence is None and old == self.defaults[level-1], "incorrect default CRT update")
                    cells = [self.defaults[level-1]] * self.radix
                    old_root = self.defaults[level].root
                else:
                    require(type(evidence) is list and len(evidence) == self.radix-1, "incomplete old CRT page")
                    cells = [self.child(level-1, x) for x in evidence]
                    cells.insert(digit, old)
                    old_root = self.page_root(level, version, cells)[0]
                cells[digit] = new
                old = Pin(version, old_root)
                new = Pin(version+1, self.page_root(level, version+1, cells)[0])
        require(old == pin, "point differs from the authenticated CRT root")
        return old if new is None else new


class Page:
    def __init__(self, suite, level):
        self.radix = suite.radix
        initial = (suite.defaults[level-1],) * suite.radix
        self.current = list(initial)
        self.changes = []
        self.snapshots = [initial]
        self.heads = [suite.defaults[level].root]

    def at(self, version):
        require(uint(version) and version <= len(self.changes), "unknown original CRT page version")
        if version == len(self.changes):
            return self.current
        number, tail = divmod(version, self.radix)
        cells = list(self.snapshots[number])
        for digit, child in self.changes[version-tail:version]:
            cells[digit] = child
        return cells

    def replace(self, digit, child, root):
        self.current[digit] = child
        self.changes.append((digit, child))
        self.heads.append(root)
        if len(self.changes) % self.radix == 0:
            self.snapshots.append(tuple(self.current))

    def revert(self, version):
        self.current = list(self.at(version))
        del self.changes[version:]
        del self.heads[version+1:]
        del self.snapshots[1 + version // self.radix:]


class Archive(VersionedArchive):
    def _path(self, pin, index):
        s = self.suite
        require(isinstance(pin, Pin) and uint(pin.version) and uint(index) and index < s.capacity,
                "unknown original CRT point")
        path = []
        for level in range(s.depth, 0, -1):
            page_id = index >> (s.shift * level)
            digit = (index >> (s.shift * (level-1))) % s.radix
            page = self.pages.get((level, page_id))
            if page is None:
                require(pin == s.defaults[level], "unknown original CRT page")
                cells = [s.defaults[level-1]] * s.radix
            else:
                cells = page.at(pin.version)
                require(page.heads[pin.version] == pin.root, "wrong original CRT page head")
            path.append((level, page_id, digit, pin, cells))
            pin = cells[digit]
        path.reverse()
        return pin.root, path

    def open(self, pin, index):
        leaf, path = self._path(pin, index)
        s = self.suite
        evidence = []
        for level, _, digit, head, cells in path:
            root, e = s.page_root(level, head.version, cells)
            require(root == head.root, "reconstructed CRT page diverged")
            m = s.message(level, digit, cells[digit])
            q, r = divmod(e - m, s.prime(digit, s.time(head.version)))
            require(r == 0, "incorrect original CRT residue")
            evidence.append([head.version, s.group.wire(pow(s.group.base, q, s.group.modulus))])
        return leaf, caps.encode([b'CRT-read1', evidence])

    def write(self, index, expected, value):
        require(digest(expected) and digest(value), "invalid CRT cell replacement")
        leaf, path = self._path(self.pin, index)
        require(leaf == expected and uint(self.pin.version+1), "stale CRT point write")
        s = self.suite
        new, staged, evidence = Pin(0, value), [], []
        for level, page_id, digit, old, actual in path:
            others = [[c.version, c.root] for i, c in enumerate(actual) if i != digit] if old.version else None
            evidence.append([old.version, others])
            cells = list(actual)
            cells[digit] = new
            root, _ = s.page_root(level, old.version+1, cells)
            staged.append((level, page_id, digit, new, root))
            new = Pin(old.version+1, root)
        packet = caps.encode([b'CRT-write1', evidence])
        for level, page_id, digit, child, root in staged:
            key = level, page_id
            if self._undo is not None and key not in self._undo:
                self._undo[key] = len(self.pages[key].changes) if key in self.pages else None
            if key not in self.pages:
                self.pages[key] = Page(s, level)
            self.pages[key].replace(digit, child, root)
        self.pin = new
        self.edits.append(index)
        return packet
