#!/usr/bin/env python3
"""Check padded selector controls using shifts, Boolean operations and addition.

Exercises the certified-root historical index with a distinct encoding profile.
The current predecessor and finger dictionary remain correctness oracles; this
does NOT implement the Andersson--Thorup dynamic predecessor theorem. Counts
broadcast work and actual page hashes, with no timings or complete-log claim.
"""

import argparse
import ast
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import inspect
import itertools
import json
from pathlib import Path
import random
import textwrap
from unittest.mock import patch

import check_selector_tree as base


PROFILE_TAG = b'basic-selector-v1\x00'


@dataclass(frozen=True)
class Geometry:
    lane: int
    shift: int
    mask: int
    width: int
    rounds: int


def make_geometry(capacity):
    assert capacity >= 2 and capacity & (capacity-1) == 0
    lane, shift = 1, 0
    while (1 << lane) < (capacity << 1):
        lane <<= 1
        shift += 1
    rounds, span = 0, 1
    while span < capacity:
        rounds += 1
        span <<= 1
    return Geometry(lane, shift, (1 << lane)-1, capacity << shift, rounds)


# Explicit finite profile initialization, not an unbounded lookup instruction.
# Capacity 32 is used only by the standalone control arithmetic fixtures.
GEOMETRY = tuple(make_geometry(b) if b in (2, 4, 8, 16, 32) else None
                 for b in range(33))


def broadcast(value, capacity, geometry):
    assert 0 <= value <= geometry.mask
    word, span, steps = value, 1, 0
    while span < capacity:
        word |= word << (span << geometry.shift)
        span <<= 1
        steps += 1
    return word, steps


class BasicOrder:
    def __init__(self, capacity, events=None):
        self.b, self.geometry = capacity, GEOMETRY[capacity]
        self.events = events if events is not None else Counter()
        self.index, self.count = 0, 0
        units, first = broadcast(1, capacity, self.geometry)
        self.guard = units << (self.geometry.lane-1)
        self.inverse, second = broadcast(capacity, capacity, self.geometry)
        self.events['control_instances'] += 1
        self.events['control_setup_broadcast_steps'] += first+second
        assert self.geometry.width <= (base.PACK_BYTES << 3)

    def slot(self, rank):
        assert 0 <= rank < self.count
        return (self.index >> (rank << self.geometry.shift)) & self.geometry.mask

    def rank(self, slot):
        assert 0 <= slot < self.count
        return (self.inverse >> (slot << self.geometry.shift)) & self.geometry.mask

    def insert(self, rank):
        assert 0 <= rank <= self.count < self.b
        slot, g = self.count, self.geometry
        if rank < slot:
            threshold, steps = broadcast(rank, self.b, g)
            occupied = (1 << (slot << g.shift))-1
            marked = ((self.inverse | self.guard)-threshold) & self.guard & occupied
            self.inverse += marked >> (g.lane-1)
            self.events['control_nonend_inserts'] += 1
            self.events['control_insert_broadcast_steps'] += steps
        else:
            self.events['control_end_inserts'] += 1
        offset = slot << g.shift
        self.inverse = (self.inverse & ~(g.mask << offset)) | (rank << offset)
        offset = rank << g.shift
        low = (1 << offset)-1
        self.index = ((self.index & low) | (slot << offset) |
                      ((self.index & ~low) << g.lane))
        self.count += 1
        return slot

    def audit(self):
        slots = [self.slot(r) for r in range(self.count)]
        assert sorted(slots) == list(range(self.count))
        assert self.index >> (self.count << self.geometry.shift) == 0
        for slot in range(self.b):
            rank = (self.inverse >> (slot << self.geometry.shift)) & self.geometry.mask
            assert rank == (slots.index(slot) if slot < self.count else self.b)


class BasicHeader(base.Header):
    def encode(self):
        return PROFILE_TAG+super().encode()

    def slot(self, rank):
        g = GEOMETRY[self.b]
        return (self.index >> (rank << g.shift)) & g.mask

    def selected(self, slot):
        g = GEOMETRY[self.b]
        # Keep padding bits visible so malformed ordinals can be rejected.
        return (self.selectors >> (slot << g.shift)) & g.mask

    @staticmethod
    def initial_selectors(capacity):
        g, selectors = GEOMETRY[capacity], 0
        for slot in range(capacity):
            selectors |= slot << (slot << g.shift)
        return selectors

    @staticmethod
    def replace_selector(capacity, selectors, slot, ordinal):
        assert 0 <= slot < capacity and 0 <= ordinal < (capacity << 1)
        g = GEOMETRY[capacity]
        offset = slot << g.shift
        return (selectors & ~(g.mask << offset)) | (ordinal << offset)


class BasicIndex(base.Index):
    header_type = BasicHeader

    def _make_order(self, capacity):
        return BasicOrder(capacity, self.events)

    def _rebase(self, node, lo, hi, capacity, items):
        before = self.events.copy()
        super()._rebase(node, lo, hi, capacity, items)
        assert self.events['control_insert_broadcast_steps'] == before['control_insert_broadcast_steps']
        assert self.events['control_nonend_inserts'] == before['control_nonend_inserts']
        assert self.events['control_end_inserts']-before['control_end_inserts'] == len(items)
        self.events['rebase_end_inserts'] += len(items)

    def audit(self, expected):
        super().audit(expected)
        e = self.events
        assert e['control_end_inserts']+e['control_nonend_inserts'] == e['packed_insertions']+e['rebase_end_inserts']
        assert e['control_insert_broadcast_steps'] <= GEOMETRY[self.degree].rounds*e['control_nonend_inserts']
        assert e['control_setup_broadcast_steps'] <= 2*GEOMETRY[self.degree].rounds*e['control_instances']


def bounded_opening(opening):
    """Bound typed controls before encoding/hashing; not a byte-wire parser."""
    h = opening.header
    if type(h) is not BasicHeader or type(h.b) is not int or h.b not in (2, 4, 8, 16):
        return False
    integers = (h.hid, h.node, h.page, h.prefix, h.level, h.lo, h.hi, h.count)
    if any(type(value) is not int or not 0 <= value < (1 << 64) for value in integers):
        return False
    if not (1 <= h.count <= h.b and h.b <= h.prefix <= (h.b << 1) and h.level <= 32):
        return False
    if not 0 <= h.lo < h.hi <= base.LIMIT or type(h.root) is not bytes or len(h.root) != 32:
        return False
    if type(opening.rank) is not int or not 0 <= opening.rank < h.count:
        return False
    g = GEOMETRY[h.b]
    if any(type(value) is not int or not 0 <= value < (1 << g.width)
           for value in (h.index, h.selectors)):
        return False
    if h.index >> (h.count << g.shift):
        return False
    slot = h.slot(opening.rank)
    return 0 <= slot < h.count and 0 <= h.selected(slot) < h.prefix


def verify_basic(root_hash, key, proof):
    if (type(root_hash) is not bytes or len(root_hash) != 32 or
            not isinstance(proof, base.QueryProof) or
            type(proof.path) is not tuple or type(proof.leaf) is not tuple or
            len(proof.path) > 32 or not 1 <= len(proof.leaf) <= 2):
        return False, None
    if any(not bounded_opening(opening) for opening in proof.path+proof.leaf):
        return False, None
    return base.verify(root_hash, key, proof)


def check_control_arithmetic():
    rng, cases, events = random.Random(15112027), 0, Counter()
    for b in (2, 4, 8, 16, 32):
        permutations = (list(itertools.permutations(range(b))) if b <= 4 else
                        [tuple(range(b)), tuple(reversed(range(b)))]+
                        [rng.sample(range(b), b) for _ in range(80)])
        for keys in permutations:
            order, original, inserted = BasicOrder(b, events), base.Order(b), []
            for key in keys:
                rank = sum(old < key for old in inserted)
                prior = events['control_insert_broadcast_steps']
                end = rank == len(inserted)
                slot = order.insert(rank)
                assert original.insert(rank) == slot == len(inserted)
                assert events['control_insert_broadcast_steps']-prior == (0 if end else GEOMETRY[b].rounds)
                inserted.append(key)
                slots = [order.slot(r) for r in range(order.count)]
                assert [inserted[s] for s in slots] == sorted(inserted)
                assert slots == [original.slot(r) for r in range(original.count)]
                assert [order.rank(s) for s in range(order.count)] == [original.rank(s) for s in range(original.count)]
                order.audit()
                cases += 1
        selectors = BasicHeader.initial_selectors(b)
        scalar = list(range(b))
        for _ in range(100):
            slot, ordinal = rng.randrange(b), rng.randrange(2*b)
            scalar[slot] = ordinal
            selectors = BasicHeader.replace_selector(b, selectors, slot, ordinal)
            g = GEOMETRY[b]
            assert [(selectors >> (s << g.shift)) & g.mask for s in range(b)] == scalar
        # Sorted rebuilding has zero insertion broadcasts, including full pages.
        local, order = Counter(), None
        order = BasicOrder(b, local)
        for slot in range(b):
            order.insert(slot)
        assert local['control_insert_broadcast_steps'] == 0
        assert local['control_end_inserts'] == b
        assert local['control_setup_broadcast_steps'] <= 2*b
    return {'insertion_cases': cases, 'selector_replacements': 500, 'events': dict(events)}


def check_profile_boundaries():
    current, legacy = BasicIndex(4), base.Index(4)
    for key in (2, 5, 8, 11, 14, 17):
        current.set(key, key+1)
        legacy.set(key, key+1)
    root, key = current.headers[current.root.hid].hashed, 2
    proof = current.query(current.root.hid, key)
    assert verify_basic(root, key, proof) == (True, key+1)
    assert root != legacy.headers[legacy.root.hid].hashed
    first, bad = proof.leaf[0], []
    h = first.header
    g = GEOMETRY[h.b]
    assert g.mask >= (h.b << 1)  # This fixture has real padding bits.
    slot = h.slot(first.rank)
    invalid_ordinal = ((h.selectors & ~(g.mask << (slot << g.shift))) |
                       ((h.b << 1) << (slot << g.shift)))
    for header in (
            base.Header(**h.__dict__), replace(h, index=-1),
            replace(h, index=1 << g.width), replace(h, selectors=-1),
            replace(h, selectors=1 << g.width), replace(h, selectors=invalid_ordinal),
            replace(h, count=0), replace(h, prefix=(h.b << 1)+1),
            replace(h, hid=1 << 80)):
        bad.append(replace(proof, leaf=(replace(first, header=header),)+proof.leaf[1:]))
    # Reject every malformed control before even encoding a valid ancestor.
    with patch.object(base, 'digest', side_effect=AssertionError('hashed before bounds')):
        with patch.object(BasicHeader, 'encode', side_effect=AssertionError('encoded before bounds')):
            for attack in bad:
                assert verify_basic(root, key, attack) == (False, None)
            legacy_proof = legacy.query(legacy.root.hid, key)
            assert verify_basic(legacy.headers[legacy.root.hid].hashed, key, legacy_proof) == (False, None)
    return len(bad)+1


def check_operation_syntax():
    """Scope: these control methods, not Python internals or the locator oracle."""
    functions = [make_geometry, broadcast, BasicOrder.__init__, BasicOrder.slot,
                 BasicOrder.rank, BasicOrder.insert, BasicHeader.slot,
                 BasicHeader.selected, BasicHeader.initial_selectors,
                 BasicHeader.replace_selector]
    for function in functions:
        tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
        for node in ast.walk(tree):
            assert not isinstance(node, ast.BinOp) or not isinstance(node.op, (ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow))
            assert not isinstance(node, ast.Attribute) or node.attr not in ('bit_length', 'bit_count')
    return len(functions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Run without -O; assertions implement this diagnostic.')
    arithmetic = check_control_arithmetic()
    syntax = check_operation_syntax()
    boundaries = check_profile_boundaries()
    scenarios = [base.run(b, pattern, 15112026, BasicIndex, verify_basic)
                 for b in (4, 8, 16) for pattern in ('ascending', 'descending', 'random')]
    sources = [Path(__file__), Path(base.__file__),
               Path(__file__).with_name('check_skew_page_authentication.py')]
    result = {
        'scope': 'basic-instruction selector adapter correctness only; predecessor and finger dictionaries are oracles; certified roots; no timings',
        'profile_tag_hex': PROFILE_TAG.hex(),
        'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
        'arithmetic': arithmetic, 'checked_control_functions': syntax,
        'prehash_profile_or_bounds_rejections': boundaries, 'scenarios': scenarios,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'passed': True, 'arithmetic_cases': arithmetic['insertion_cases'],
                      'scenarios': len(scenarios), 'prehash_rejections': boundaries,
                      'historical_queries': sum(x['historical_queries'] for x in scenarios),
                      'rejected': sum(x['tampered_or_wrong_root_rejections']+
                                      x['nonadjacent_genuine_neighbor_rejections'] for x in scenarios)}))


if __name__ == '__main__':
    main()
