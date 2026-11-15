#!/usr/bin/env python3
"""Exact fixed-word check of dynamic perfect bit compression (PT 2014).

This emulates word-RAM multiplication/bit-index operations; it is NOT a CPU
benchmark. Only profile setup and independent checks iterate over positions.
Dynamic add/remove/compress use a fixed number of word operations. Block
orientation is explicit, including a diagnostic of the source's printed
same-parity expression. This is prior-art machinery, not a new cryptosystem.
"""

import argparse
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import random


def low_mask(bits):
    return (1 << bits)-1


def lsb(value):
    assert value > 0
    return (value & -value).bit_length()-1


def insert_lane(word, lane_bits, index, value, mask):
    below = low_mask(index*lane_bits)
    return ((word & below) | ((word & ~below) << lane_bits)
            | (value << (index*lane_bits))) & mask


def remove_lane(word, lane_bits, index):
    below = low_mask(index*lane_bits)
    return (word & below) | ((word >> lane_bits) & ~below)


@dataclass(frozen=True)
class Profile:
    w: int
    k: int
    b: int
    mask: int
    even: int
    s0: int
    repeat2: int
    guards: int
    lane_starts: int
    s1: int
    c_bits: int
    c_starts: int
    c_guards: int

    @classmethod
    def make(cls, w, k):
        assert w & (w-1) == k & (k-1) == 0 and k >= 4 and k**4 <= w
        b = w//(k*k)
        c_bits = 1 << (w.bit_length()-1).bit_length()
        assert c_bits*k <= w and 4*b*k <= w
        even = sum(low_mask(b) << (i*b) for i in range(0, k*k, 2))
        shifts = k*k//2
        s0 = sum(1 << (2*b*s+s) for s in range(shifts))
        repeat2 = sum(1 << (2*b*s) for s in range(shifts))
        guards = repeat2 << (3*b//2)
        lane_starts = sum(1 << (4*b*h) for h in range(k))
        s1 = sum(1 << (4*b*(k-1-h)+h) for h in range(k))
        c_starts = sum(1 << (c_bits*h) for h in range(k))
        return cls(w, k, b, low_mask(w), even, s0, repeat2, guards,
                   lane_starts, s1, c_bits, c_starts,
                   c_starts << (c_bits-1))


class Compression:
    """Five mutable words plus shared profile constants; no full-key array."""

    def __init__(self, profile):
        self.p = profile
        self.bits = self.shifts = self.reorder = self.positions = self.count = 0

    def pack(self, value):
        p = self.p
        x = value & self.bits
        first = ((x & p.even)*((self.shifts >> p.b) & p.even)) & p.mask
        second = (((x >> p.b) & p.even)*(self.shifts & p.even)) & p.mask
        return ((first >> (p.w-2*p.b))+(second >> (p.w-2*p.b))) & low_mask(2*p.b)

    def compress(self, value):
        p = self.p
        packed = self.pack(value)
        isolated = (((self.reorder*packed) & p.mask) >> (2*p.b)) & p.lane_starts
        return (((p.s1*isolated) & p.mask) >> ((p.k-1)*4*p.b)) & low_mask(self.count)

    def rank_lt(self, position):
        p = self.p
        assert 0 <= position <= p.w
        flags = ((self.positions | p.c_guards)-position*p.c_starts) & p.c_guards
        flags &= low_mask(self.count*p.c_bits)
        return (lsb(flags) >> (p.c_bits.bit_length()-1)) if flags else self.count

    def shift(self, block):
        p = self.p
        one_hot = (self.shifts >> ((p.k*p.k-1-block)*p.b)) & low_mask(p.b)
        return lsb(one_hot) if one_hot else 0

    def add(self, position):
        p = self.p
        assert 0 <= position < p.w and self.count < p.k
        assert not self.bits & (1 << position)
        block = position >> (p.b.bit_length()-1)
        old_shift = self.shift(block)
        first = self.rank_lt(block*p.b)
        after = self.rank_lt((block+1)*p.b)
        reverse_offset = (p.k*p.k-1-block)*p.b
        self.shifts &= ~(low_mask(p.b) << reverse_offset)
        self.bits |= 1 << position
        outside = self.pack(self.bits)
        block_bits = (self.bits >> (block*p.b)) & low_mask(p.b)
        offers = (p.s0*block_bits) & p.mask
        intersections = ((outside*p.repeat2) & p.mask) & offers
        flags = (p.guards-intersections) & p.guards
        assert flags
        new_shift = lsb(flags) >> ((2*p.b).bit_length()-1)
        self.shifts |= 1 << (reverse_offset+new_shift)
        interval = low_mask(after*4*p.b) ^ low_mask(first*4*p.b)
        moved = self.reorder & interval
        delta = old_shift-new_shift
        moved = (moved << delta) if delta >= 0 else (moved >> -delta)
        self.reorder = ((self.reorder & ~interval) | moved) & p.mask
        h = self.rank_lt(position)
        offset = (position & (p.b-1))+new_shift
        self.reorder = insert_lane(self.reorder, 4*p.b, h, 1 << (2*p.b-offset), p.mask)
        self.positions = insert_lane(self.positions, p.c_bits, h, position, p.mask)
        self.count += 1

    def remove(self, position):
        assert self.bits & (1 << position)
        h = self.rank_lt(position)
        self.bits &= ~(1 << position)
        self.positions = remove_lane(self.positions, self.p.c_bits, h)
        self.reorder = remove_lane(self.reorder, 4*self.p.b, h)
        self.count -= 1


def reference_gather(value, positions):
    return sum(((value >> bit) & 1) << i for i, bit in enumerate(sorted(positions)))


def check_state(state, positions, rng, counts, exhaustive=False):
    """Slow independent invariants and scalar references: outside datapath."""
    p = state.p
    ordered = sorted(positions)
    assert state.count == len(ordered)
    assert state.bits == sum(1 << x for x in ordered)
    assert state.positions == sum(x << (p.c_bits*h) for h, x in enumerate(ordered))
    assert all(0 <= x <= p.mask for x in
               (state.bits, state.shifts, state.reorder, state.positions, state.count))
    shifts = [state.shift(i) for i in range(p.k*p.k)]
    locations = [x % p.b+shifts[x//p.b] for x in ordered]
    assert len(locations) == len(set(locations))
    assert state.reorder == sum(1 << (4*p.b*h+2*p.b-pos)
                                for h, pos in enumerate(locations))
    for block in range(p.k*p.k):
        counts['block_checks'] += 1
        assert shifts[block] < p.k*p.k//2
    for position in set([0, p.w]+ordered+[min(p.w, x+1) for x in ordered]):
        assert state.rank_lt(position) == sum(x < position for x in ordered)
        counts['rank_queries'] += 1
    values = [0, p.mask]+[rng.getrandbits(p.w) for _ in range(12)]
    if exhaustive:
        values += [sum(((bits >> h) & 1) << bit for h, bit in enumerate(ordered))
                   for bits in range(1 << len(ordered))]
    for value in values:
        packed = sum(((value & state.bits) >> (i*p.b) & low_mask(p.b)) << shifts[i]
                     for i in range(p.k*p.k))
        assert state.pack(value) == packed
        assert state.compress(value) == reference_gather(value, ordered)
        counts['compression_queries'] += 1
    counts['states'] += 1


def printed_expression_example():
    p = Profile.make(256, 4)
    state = Compression(p)
    state.bits = 1
    state.shifts = sum(1 << (p.b*i) for i in range(p.k*p.k))
    reverse_offset = (p.k*p.k-1)*p.b
    state.shifts ^= 3 << reverse_offset  # s_0=1; all other shifts zero.
    x = 1
    # Literal same-parity expression, with reversed shift fields as printed.
    a = ((x & p.even)*(state.shifts & p.even)) & p.mask
    b = (((x >> p.b) & p.even)*((state.shifts >> p.b) & p.even)) & p.mask
    printed = (((a+b) & p.mask) >> (p.w-2*p.b)) & low_mask(2*p.b)
    actual = state.pack(x)
    assert printed == 1 and actual == 2
    return {'word_bits': p.w, 'capacity': p.k, 'significant_mask': 1,
            'input': x, 'block_zero_shift': 1, 'other_block_shifts': 0,
            'printed_same_parity': printed,
            'scalar_reference': 2, 'explicit_cross_parity': actual,
            'scope': 'literal page-12 formula under its reversed block convention'}


def run():
    rng = random.Random(0xC0A1E5CE)
    results = []
    for w, k in [(256, 4), (1024, 4), (4096, 8), (65536, 16)]:
        p = Profile.make(w, k)
        counts = dict(word_bits=w, capacity=k, block_bits=p.b, states=0,
                      updates=0, compression_queries=0, rank_queries=0, block_checks=0)
        state = Compression(p)
        positions = set()
        check_state(state, positions, rng, counts)
        # Equal offsets force shift collisions; clustered bits reset occupied
        # blocks; end positions exercise both reversed packing boundaries.
        batches = [list(range(k)), [i*p.b for i in range(k)],
                   [w-1-i for i in range(k)], [0, w-1, p.b-1, p.b]]
        for batch in batches:
            for bit in dict.fromkeys(batch):
                state.add(bit)
                positions.add(bit)
                counts['updates'] += 1
                check_state(state, positions, rng, counts, exhaustive=k <= 8)
            for bit in rng.sample(sorted(positions), len(positions)):
                state.remove(bit)
                positions.remove(bit)
                counts['updates'] += 1
                check_state(state, positions, rng, counts, exhaustive=k <= 8)
        for _ in range(300):
            if positions and (len(positions) == k or rng.randrange(2)):
                bit = rng.choice(sorted(positions))
                state.remove(bit)
                positions.remove(bit)
            else:
                bit = rng.randrange(w)
                while bit in positions:
                    bit = rng.randrange(w)
                state.add(bit)
                positions.add(bit)
            counts['updates'] += 1
            check_state(state, positions, rng, counts, exhaustive=k <= 8)
        results.append(counts)
    # Small exhaustive subsets span low/high positions, block parity and
    # insertion-order differences. Independent oracle checks all bit patterns.
    p = Profile.make(256, 4)
    pool = [0, 1, 15, 16, 17, 31, 32, 63, 127, 128, 254, 255]
    counts = dict(states=0, updates=0, compression_queries=0, rank_queries=0, block_checks=0)
    for size in range(1, 5):
        for subset in itertools.combinations(pool, size):
            for order in [subset, tuple(reversed(subset))]:
                state = Compression(p)
                positions = set()
                for bit in order:
                    state.add(bit)
                    positions.add(bit)
                    counts['updates'] += 1
                check_state(state, positions, rng, counts, exhaustive=True)
    return {'scope': 'fixed-width word algorithm correctness, prior art, no CPU timings',
            'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'profile_setup': 'O(k^2) shared word operations, O(1) retained words',
            'mutable_control_words': 5, 'printed_formula_fixture': printed_expression_example(),
            'profiles': results, 'small_subset_checks': counts}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = run()
    if args.output:
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
