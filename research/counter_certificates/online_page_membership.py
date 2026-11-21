"""Archive arbitrary existing point reads under exact earlier page roots, using only observed edits."""

from bisect import bisect_right
from struct import pack

import external_prefix_caps as caps
import containment_membership as containment
from historical_point_vector import Pin, Suite as ProductPages
import lifetime_quotients as life
from packed_digit_runs import require
import temporal_membership as temporal
from vindex_history import digest, uint


class ProofSuite:
    path_tag = b'HPV-pathT1'

    def __init__(self, suite, *, challenge_bits=128, layout='dyadic'):
        require(isinstance(suite, ProductPages) and suite.group is not None,
                "temporal product proofs require signed accumulator pages")
        require(layout in ('dyadic', 'containment'), "unknown temporal page layout")
        self.suite = suite
        self.layout = containment if layout == 'containment' else temporal
        self.bridge = life.Profile(suite.group, caps.hashed(b'HPV-time1', suite.context),
                                   representative_bits=suite.prime_bits, challenge_bits=challenge_bits)

    def scope(self, level, page_id):
        return caps.hashed(b'HPV-nodet1', self.suite.context, pack('>BQ', level, page_id))

    def build(self, level, page_id, page, start, stop):
        return Epoch(self, level, page_id, page, start, stop)

    def verify(self, pin, index, value, packet):
        s = self.suite
        require(isinstance(pin, Pin) and uint(pin.version) and uint(index) and index < s.capacity and digest(value),
                "invalid historical page request")
        body = caps.decode(packet)
        require(type(body) is list and len(body) == 2 and body[0] == b'HPV-pathT1'
                and type(body[1]) is list and len(body[1]) == s.depth, "invalid temporal page path")
        for level, entry in zip(range(s.depth, 0, -1), body[1], strict=True):
            if pin.version == 0:
                require(entry is None and pin == s.defaults[level], "incorrect uninitialized temporal page")
                pin = s.defaults[level-1]
                continue
            require(type(entry) is list and len(entry) == 3 and uint(entry[0]), "invalid historic child pin")
            child = Pin(entry[0], entry[1])
            if level == 1:
                require(child.version == 0 and digest(child.root), "malformed retained row value")
            else:
                s.group.unit(child.root)
            page_id = index >> (s.shift * level)
            digit = (index >> (s.shift * (level - 1))) % s.radix
            point = temporal.Point(pin.version, self.scope(level, page_id), pin.root)
            self.layout.verify(self.bridge, point, s.label(level, digit, child), entry[2])
            pin = child
        require(pin == Pin(0, value), "different original row at the verified point")


class Epoch:
    def __init__(self, proofs, level, page_id, page, start, stop):
        s = proofs.suite
        self.start, self.stop = start, stop
        require(start % s.radix == 0 and start < stop <= min(start + s.radix, len(page.changes)),
                "invalid local historic window")
        source = page.snapshots[start // s.radix]
        initial = s.empty_pages[level].cells if source is None else source
        self.versions = [[] for _ in range(s.radix)]
        self.values, births, deaths, factors = [], [], [], []
        known = {}

        def mint(digit, value, time):
            factor = s.label(level, digit, value)
            require(known.setdefault(factor, (digit, value)) == (digit, value), "distinct cell representatives coincide")
            self.versions[digit].append((time, len(self.values)))
            self.values.append(value)
            births.append(time)
            deaths.append(None)
            factors.append(factor)

        for digit, value in enumerate(initial):
            mint(digit, value, start)
        for time in range(start + 1, stop + 1):
            digit, value = page.changes[time-1]
            previous = self.versions[digit][-1][1]
            if self.values[previous] != value:
                deaths[previous] = time
                mint(digit, value, time)
        scope = proofs.scope(level, page_id)
        points = [temporal.Point(t, scope, page.heads[t]) for t in range(start, stop + 1)]
        lives = [life.Life(a, b, p) for a, b, p in zip(births, deaths, factors, strict=True)]
        self.table = proofs.layout.Archive(proofs.bridge, points, lives, allow_disjoint_repetitions=True)

    def get(self, pin, digit):
        t = pin.version - self.start
        require(0 <= t < len(self.table.points) and self.table.points[t].root == pin.root,
                "wrong original page head")
        history = self.versions[digit]
        where = bisect_right(history, (pin.version, len(self.values))) - 1
        token = history[where][1]
        return self.values[token], self.table.opening(t, token)


class Archive:
    def __init__(self, points, proofs):
        require(points.suite.context == proofs.suite.context, "unrelated temporal page suite")
        self.points, self.proofs, self.pages = points, proofs, {}
        self.covered = 0
        self.head = points.suite.defaults[-1]
        self.jobs = self.compiled_versions = self.compiled_initial_slots = 0

    def advance(self):
        a, s = self.points, self.proofs.suite
        require(a._undo is None and self.covered <= len(a.edits), "uncommitted or shortened point history")
        if self.covered:
            require(a.pages[s.depth, 0].heads[self.covered] == self.head.root, "changed indexed point history")
        touched = set()
        for offset in range(self.covered, len(a.edits)):
            address = a.edits[offset]
            for level in range(1, s.depth + 1):
                touched.add((level, address >> (level * s.shift)))
        staging = []
        for level, page_id in sorted(touched):
            page = a.pages[level, page_id]
            prior = self.pages.get((level, page_id), ())
            start_index = prior[-1].stop // s.radix if prior else 0
            end = len(page.changes)
            fresh = []
            for start in range(start_index * s.radix, end, s.radix):
                fresh.append(self.proofs.build(level, page_id, page, start, min(start + s.radix, end)))
            staging.append(((level, page_id), start_index, fresh))
        for key, first, epochs in staging:
            self.pages.setdefault(key, [])[first:] = epochs
            self.jobs += len(epochs)
            self.compiled_versions += sum(e.stop - e.start + 1 for e in epochs)
            self.compiled_initial_slots += len(epochs) * s.radix
        self.covered, self.head = len(a.edits), a.pin

    def open(self, pin, index):
        s = self.proofs.suite
        require(isinstance(pin, Pin) and uint(pin.version) and pin.version <= self.covered and uint(index)
                and index < s.capacity, "unsupported original temporal point")
        path = []
        for level in range(s.depth, 0, -1):
            if pin.version == 0:
                require(pin == s.defaults[level], "incorrect empty original page")
                path.append(None)
                pin = s.defaults[level-1]
                continue
            page_id = index >> (level * s.shift)
            digit = (index >> ((level - 1) * s.shift)) % s.radix
            epochs = self.pages.get((level, page_id), ())
            number = (pin.version - 1) // s.radix
            require(number < len(epochs), "unknown historic local version")
            pin, opening = epochs[number].get(pin, digit)
            path.append([pin.version, pin.root, opening])
        return pin.root, caps.encode([self.proofs.path_tag, path])
