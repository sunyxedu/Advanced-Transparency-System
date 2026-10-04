#!/usr/bin/env python3
"""Exact Elias--Fano phase/accounting screen for radix source selection.

Encoded payloads are Python integers. Binary-search popcount implements the
select oracle; this does NOT implement constant-time succinct bitvector select
or a native allocated-memory bound. No authenticated log profile is changed.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import random


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def ceiling_power(value):
    return 1 << (max(1, value)-1).bit_length()


def select_one(bits, rank):
    """Independent popcount descent, not a constant-time implementation."""
    assert 0 <= rank < bits.bit_count()
    offset = 0
    while bits.bit_length() > 1:
        half = 1 << ((bits.bit_length()-1).bit_length()-1)
        lower = bits & ((1 << half)-1)
        count = lower.bit_count()
        if rank < count:
            bits = lower
        else:
            rank -= count
            offset += half
            bits >>= half
    assert bits == 1 and rank == 0
    return offset


class ListEncoding:
    def __init__(self):
        self.capacity = self.low_width = self.length = 0
        self.low = self.high = self.high_length = 0

    def at(self, rank):
        assert 0 <= rank < self.length
        high = select_one(self.high, rank)-rank
        low = (self.low >> (rank*self.low_width)) & ((1 << self.low_width)-1)
        return (high << self.low_width) | low

    def decoded(self):
        # Enumerate one bits directly, independently of select_one's descent.
        bits, values = self.high, []
        while bits:
            least = bits & -bits
            position = least.bit_length()-1
            rank = len(values)
            lower = (self.low >> (rank*self.low_width)) & ((1 << self.low_width)-1)
            values.append(((position-rank) << self.low_width) | lower)
            bits ^= least
        assert len(values) == self.length
        return values

    def append(self, value):
        assert self.length < self.capacity
        position = (value >> self.low_width)+self.length
        assert self.high_length <= position < 2*self.capacity
        self.low |= (value & ((1 << self.low_width)-1)) << (self.length*self.low_width)
        self.high |= 1 << position
        appended_bits = position+1-self.high_length
        self.high_length = position+1
        self.length += 1
        return appended_bits

    def rebuild(self, universe, capacity):
        values = self.decoded()
        assert universe & (universe-1) == capacity & (capacity-1) == 0
        assert 1 <= capacity <= universe and len(values) <= capacity
        self.capacity = capacity
        self.low_width = universe.bit_length()-capacity.bit_length()
        self.length = self.low = self.high = self.high_length = 0
        written = sum(self.append(value) for value in values)
        return len(values), written

    def reserved_bits(self):
        return self.capacity*(self.low_width+2)


class SelectPhases:
    def __init__(self, alphabet):
        assert alphabet >= 1 and alphabet & (alphabet-1) == 0
        self.alphabet = alphabet
        # Dense O(A)-word descriptors, plus an active-label list. The latter
        # prevents scanning all A absent labels on each universe expansion.
        self.lists = [None]*alphabet
        self.active = []
        self.universe = 1
        self.size = 0
        self.phase_count = self.phase_capacity_sum = 0
        self.rebuilt_fields = self.high_appended_bits = 0
        self.universe_rebuild_visits = self.capacity_rebuilds = 0

    def rebuild(self, label, capacity):
        item = self.lists[label]
        fields, bits = item.rebuild(self.universe, capacity)
        self.rebuilt_fields += fields
        self.high_appended_bits += bits
        self.phase_count += 1
        self.phase_capacity_sum += capacity

    def append(self, label):
        assert 0 <= label < self.alphabet
        position = self.size
        target = ceiling_power(position+1)
        if target != self.universe:
            assert target == 2*self.universe
            self.universe = target
            for old_label in self.active:
                self.rebuild(old_label, self.lists[old_label].capacity)
                self.universe_rebuild_visits += 1
        if self.lists[label] is None:
            self.lists[label] = ListEncoding()
            self.active.append(label)
        item = self.lists[label]
        if item.length == item.capacity:
            self.rebuild(label, max(1, 2*item.capacity))
            self.capacity_rebuilds += 1
        self.high_appended_bits += item.append(position)
        self.size += 1
        assert self.rebuilt_fields <= 4*self.size
        assert self.phase_capacity_sum <= 8*self.size
        assert self.high_appended_bits <= 2*self.phase_capacity_sum
        assert self.universe_rebuild_visits <= 2*self.size
        assert self.capacity_rebuilds <= self.size

    def at(self, label, rank):
        item = self.lists[label]
        assert item is not None
        return item.at(rank)

    def check(self, source, pins):
        assert self.size == len(source)
        reference = [[] for _ in range(self.alphabet)]
        for position, label in enumerate(source):
            reference[label].append(position)
        assert set(self.active) == {c for c, values in enumerate(reference) if values}
        selected = 0
        for label, values in enumerate(reference):
            item = self.lists[label]
            if not values:
                assert item is None
                continue
            assert item.decoded() == values
            assert len(values) <= item.capacity < 2*len(values)
            assert item.high.bit_count() == len(values)
            assert item.high.bit_length() <= 2*item.capacity
            assert item.low.bit_length() <= item.capacity*item.low_width
            # Exact all-rank comparison on small lists; boundary/middle queries
            # plus direct enumeration on larger lists.
            ranks = range(len(values)) if len(values) <= 16 else sorted({0, 1, len(values)//2, len(values)-1})
            for rank in ranks:
                assert item.at(rank) == values[rank]
                selected += 1
        for label, rank, expected in pins:
            assert self.at(label, rank) == expected
            selected += 1
        bits = sum(self.lists[c].reserved_bits() for c in self.active)
        a = self.alphabet.bit_length()-1
        assert bits <= (2*a+6)*self.size
        return selected

    def counts(self):
        a = self.alphabet.bit_length()-1
        return dict(alphabet=self.alphabet, symbols=self.size,
                    occupied_labels=len(self.active), universe=self.universe,
                    raw_reserved_payload_bits=sum(self.lists[c].reserved_bits() for c in self.active),
                    proven_raw_bit_budget=(2*a+6)*self.size,
                    dense_descriptor_count=self.alphabet,
                    active_label_word_count=len(self.active),
                    phase_count=self.phase_count, phase_capacity_sum=self.phase_capacity_sum,
                    rebuilt_fields=self.rebuilt_fields, new_fields=self.size,
                    high_appended_bits=self.high_appended_bits,
                    universe_rebuild_visits=self.universe_rebuild_visits,
                    capacity_rebuilds=self.capacity_rebuilds)


def exhaustive():
    cases = appends = checks = selected = 0
    for alphabet, length in ((1, 10), (2, 10), (4, 6), (8, 4)):
        for sequence in itertools.product(range(alphabet), repeat=length):
            index = SelectPhases(alphabet)
            source, positions, pins = [], [[] for _ in range(alphabet)], []
            selected += index.check(source, pins)
            checks += 1
            for label in sequence:
                index.append(label)
                pins.append((label, len(positions[label]), len(source)))
                positions[label].append(len(source))
                source.append(label)
                selected += index.check(source, pins)
                appends += 1
                checks += 1
            cases += 1
    return dict(streams=cases, appended_symbols=appends, checked_prefixes=checks,
                exact_select_and_old_pin_checks=selected)


def larger_cases():
    rng = random.Random(0xEF0A2026)
    records = []
    for alphabet in (1, 2, 4, 16, 64, 256):
        for count in (0, 1, 37, 257, 4099):
            patterns = dict(hot=[alphabet-1]*count,
                            cycle=[i % alphabet for i in range(count)],
                            skew=[i % alphabet if i % 19 == 0 else 0 for i in range(count)],
                            random=[rng.randrange(alphabet) for _ in range(count)])
            for name, sequence in patterns.items():
                index = SelectPhases(alphabet)
                source, lengths, pins = [], [0]*alphabet, []
                queries = checkpoints = 0
                for label in sequence:
                    position = len(source)
                    index.append(label)
                    if position < 8 or position % 97 == 0:
                        pins.append((label, lengths[label], position))
                    lengths[label] += 1
                    source.append(label)
                    if len(source) & (len(source)-1) == 0 or len(source) == count:
                        queries += index.check(source, pins)
                        checkpoints += 1
                queries += index.check(source, pins)
                checkpoints += 1
                records.append(dict(pattern=name, **index.counts(),
                                    checked_prefixes=checkpoints, pinned_old_positions=len(pins),
                                    select_checks=queries))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'radix-select-phase-evidence.json')
    args = parser.parse_args()
    source = Path(__file__).resolve()
    fingerprint = hashlib.sha256(source.read_bytes()).hexdigest()
    evidence = dict(kind='radix-monotone-select-doubling-phase-screen', passed=False,
                    source_sha256={str(source.relative_to(REPO)): fingerprint},
                    scope='Exact encoding, stable old select answers, raw payload reservations and amortized phase counters; not cryptographic verification, native timing or allocated-memory measurement',
                    select_primitive='Python integer popcount descent checks semantics; constant-time append/select on unary bitvectors is an external data-structure premise, not implemented here',
                    storage_exclusions='Reported raw bits exclude bitvector select redundancy, word padding, descriptors, temporary rebuild copies and shared tables; the proposed complete bound adds O(M) redundancy and O(A*w) descriptors/padding under its explicit primitive premise',
                    work_unit='One old/new field, one unary bit initialized/appended, or one visited active descriptor; no Python-runtime complexity is inferred')
    try:
        evidence['exhaustive'] = exhaustive()
        evidence['larger_cases'] = larger_cases()
        assert hashlib.sha256(source.read_bytes()).hexdigest() == fingerprint
        evidence['passed'] = True
    except BaseException as error:
        evidence['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(dict(passed=True, exhaustive=evidence['exhaustive'],
                          larger_cases=len(evidence['larger_cases']), evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
