#!/usr/bin/env python3
"""Finite selector-page ownership diagnostic, not an authenticated log.

Checks packed arithmetic against scalar lanes and lifecycle accounting against
an independently reconstructed reachable graph. Immutable debug dictionaries
retain dead objects for the oracle; their Python memory use is NOT the claimed
live-space bound. There are no hashes, MMB proofs, B-tree splits, certificates,
cryptographic security tests or timings here. Run without Python's -O flag.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import itertools
import json
from pathlib import Path
import random


class Packed:
    def __init__(self, b):
        assert b > 0 and b & (b-1) == 0
        self.b, self.k = b, 2*b
        self.f = 1 << self.k.bit_length()
        self.width = self.k*self.f
        # For the illustrative profile w=b^2, <=8 words hold the vector.
        self.w = max(1, b*b)
        assert self.width <= 8*self.w
        self.c = sum(1 << (i*(self.f-1)) for i in range(self.k))
        self.g = sum(1 << (i*self.f) for i in range(self.k))
        self.high = self.g << (self.f-1)

    def expand(self, mask):
        assert 0 <= mask < 1 << self.k
        product = mask*self.c
        assert product.bit_length() <= self.width
        return product & self.g

    def nonzero(self, value):
        assert 0 <= value < 1 << self.width
        return ((value | self.high)-self.g) & self.high

    def crossings(self, before, after):
        bits = self.nonzero(before) ^ self.nonzero(after)
        while bits:
            bit = bits & -bits
            position = bit.bit_length()-1
            assert position % self.f == self.f-1
            yield position // self.f
            bits -= bit

    def scalar(self, value):
        mask = (1 << self.f)-1
        return [(value >> (i*self.f)) & mask for i in range(self.k)]


@dataclass(frozen=True)
class Entry:
    node: int
    page: int
    ordinal: int
    slot: int
    payload: tuple


@dataclass
class Page:
    node: int
    b: int
    entries: list
    counts: int = 0
    headers: int = 0
    activations: Counter = field(default_factory=Counter)
    deactivations: Counter = field(default_factory=Counter)


@dataclass
class Header:
    node: int
    page: int
    prefix: int
    selectors: int
    mask: int
    refs: int = 0
    ever: bool = False
    died: bool = False


class Model:
    def __init__(self, b):
        self.b, self.pack = b, Packed(b)
        self.selector_bits = (2*b-1).bit_length()
        self.pages, self.headers, self.current = {}, {}, {}
        self.pins = Counter()
        self.events = Counter()
        self.next_node = 0

    def selected(self, head, slot):
        return (head.selectors >> (slot*self.selector_bits)) & (2*self.b-1)

    def entry(self, hid, slot):
        h = self.headers[hid]
        ordinal = self.selected(h, slot)
        assert ordinal < h.prefix
        e = self.pages[h.page].entries[ordinal]
        assert (e.node, e.page, e.ordinal, e.slot) == (h.node, h.page, ordinal, slot)
        return e

    def _new_header(self, node, pid, selectors, mask):
        page = self.pages[pid]
        hid = len(self.headers)
        self.headers[hid] = Header(node, pid, len(page.entries), selectors, mask)
        page.headers += 1
        assert page.headers <= self.b+1
        assert selectors.bit_length() <= self.b*self.selector_bits
        self.current[node] = hid  # Weak current locator, not an ownership edge.
        self.events['headers'] += 1
        self.pin(hid)
        return hid

    def _base(self, node, values):
        assert len(values) == self.b
        pid = len(self.pages)
        entries = [Entry(node, pid, i, i, value) for i, value in enumerate(values)]
        self.pages[pid] = Page(node, self.b, entries)
        self.events['base_entries'] += self.b
        selectors = sum(i << (i*self.selector_bits) for i in range(self.b))
        return self._new_header(node, pid, selectors, (1 << self.b)-1)

    def create(self, values):
        node = self.next_node
        self.next_node += 1
        return self._base(node, values)

    def mutate(self, hid, slot, payload, noop=False):
        old = self.headers[hid]
        assert self.current[old.node] == hid and old.refs > 0
        assert 0 <= slot < self.b
        page = self.pages[old.page]
        if len(page.entries) == 2*self.b:
            values = [self.entry(hid, j).payload for j in range(self.b)]
            if not noop:
                values[slot] = payload
            self.events['rollovers'] += 1
            return self._base(old.node, values)
        ordinal = len(page.entries)
        if noop:
            page.entries.append(Entry(old.node, old.page, ordinal, -1, ('noop', 0)))
            selectors, mask = old.selectors, old.mask
            self.events['noop_entries'] += 1
        else:
            page.entries.append(Entry(old.node, old.page, ordinal, slot, payload))
            previous = self.selected(old, slot)
            lane = (2*self.b-1) << (slot*self.selector_bits)
            selectors = (old.selectors & ~lane) | (ordinal << (slot*self.selector_bits))
            mask = (old.mask & ~(1 << previous)) | (1 << ordinal)
        self.events['edit_entries'] += 1
        return self._new_header(old.node, old.page, selectors, mask)

    def _change_ref(self, hid, delta):
        pending = [(hid, delta)]
        while pending:
            target, change = pending.pop()
            h = self.headers[target]
            assert change in (-1, 1) and h.refs+change >= 0
            before_refs = h.refs
            if change == 1 and before_refs == 0:
                assert not h.ever, 'dead headers cannot be resurrected'
                h.ever = True
            h.refs += change
            self.events['scalar_ref_events'] += 1
            if (before_refs == 0) == (h.refs == 0):
                continue
            if h.refs == 0:
                assert not h.died
                h.died = True
            page = self.pages[h.page]
            before = page.counts
            after = before+change*self.pack.expand(h.mask)
            page.counts = after
            self.events['packed_updates'] += 1
            for ordinal in self.pack.crossings(before, after):
                e = page.entries[ordinal]
                counts = page.activations if change == 1 else page.deactivations
                counts[ordinal] += 1
                assert counts[ordinal] == 1, 'an entry crossed zero twice'
                assert page.deactivations[ordinal] <= page.activations[ordinal]
                self.events['entry_crossings'] += 1
                if e.payload[0] == 'child':
                    pending.append((e.payload[1], change))

    def pin(self, hid):
        # Complete the transition before recording the external root pin.
        self._change_ref(hid, 1)
        self.pins[hid] += 1

    def unpin(self, hid):
        assert self.pins[hid] > 0
        self.pins[hid] -= 1
        if not self.pins[hid]:
            del self.pins[hid]
        self._change_ref(hid, -1)

    def build_tree(self, depth):
        if depth == 0:
            return self.create([('value', 0)]*self.b)
        children = [self.build_tree(depth-1) for _ in range(self.b)]
        parent = self.create([('child', child) for child in children])
        for child in children:
            self.unpin(child)
        return parent

    def update_tree(self, root, path, value, noop=False):
        slot = path[0]
        if len(path) == 1:
            return self.mutate(root, slot, ('value', value), noop)
        old_child = self.entry(root, slot).payload
        assert old_child[0] == 'child'
        child = self.update_tree(old_child[1], path[1:], value, noop)
        parent = self.mutate(root, slot, ('child', child))
        self.unpin(child)
        return parent

    def flatten(self, root):
        assert self.headers[root].refs > 0
        values = []
        for slot in range(self.b):
            payload = self.entry(root, slot).payload
            if payload[0] == 'child':
                values.extend(self.flatten(payload[1]))
            else:
                assert payload[0] == 'value'
                values.append(payload[1])
        return tuple(values)

    def audit(self):
        # Independent scalar oracle: scan selectors, construct the reachable
        # graph from pins, and count one strong edge per selected ENTRY.
        reachable, active_entries = set(), set()
        expected_refs = Counter(self.pins)
        counts = Counter()
        pending = list(self.pins)
        while pending:
            hid = pending.pop()
            if hid in reachable:
                continue
            reachable.add(hid)
            h = self.headers[hid]
            ordinals = [self.selected(h, j) for j in range(self.b)]
            assert len(set(ordinals)) == self.b
            assert h.mask == sum(1 << i for i in ordinals)
            for slot, ordinal in enumerate(ordinals):
                e = self.entry(hid, slot)
                key = h.page, ordinal
                counts[key] += 1
                if key in active_entries:
                    continue
                active_entries.add(key)
                if e.payload[0] == 'child':
                    expected_refs[e.payload[1]] += 1
                    pending.append(e.payload[1])
        for hid, h in self.headers.items():
            assert h.refs == expected_refs[hid]
            assert (h.refs > 0) == (hid in reachable)
            assert not (h.died and h.refs)
        for pid, page in self.pages.items():
            expected = [counts[pid, i] for i in range(2*self.b)]
            assert self.pack.scalar(page.counts) == expected
            assert max(expected) <= self.b+1
            for i in range(len(page.entries)):
                assert page.activations[i]-page.deactivations[i] == (expected[i] > 0)
        assert self.events['packed_updates'] <= 2*len(self.headers)
        entries = sum(len(page.entries) for page in self.pages.values())
        assert self.events['entry_crossings'] <= 2*entries
        live_pages = {self.headers[hid].page for hid in reachable}
        # A single fixed tree image has one header per logical node. For K
        # distinct roots, the reachable union is bounded by K such images.
        assert len(reachable) <= len(self.pins)*self.next_node
        live_payloads = sum(len(self.pages[pid].entries) for pid in live_pages)
        assert live_payloads <= 2*self.b*len(self.pins)*self.next_node
        self.events['audits'] += 1
        return len(reachable), len(live_pages), live_payloads


def check_arithmetic(seed):
    rng = random.Random(seed)
    expansion_cases = lane_cases = 0
    profiles = []
    for b in (1, 2, 4, 8, 16, 32, 64):
        p = Packed(b)
        masks = range(1 << p.k) if b <= 8 else [
            0, (1 << p.k)-1,
            *[1 << j for j in range(p.k)],
            *[rng.getrandbits(p.k) for _ in range(1000)],
        ]
        for mask in masks:
            scalar = sum(((mask >> i) & 1) << (i*p.f) for i in range(p.k))
            assert p.expand(mask) == scalar
            expansion_cases += 1
        for _ in range(300):
            lanes = [rng.randrange(b+2) for _ in range(p.k)]
            before = sum(v << (i*p.f) for i, v in enumerate(lanes))
            delta = rng.choice((-1, 1))
            chosen = [rng.randrange(2) if (v > 0 if delta < 0 else v < b+1)
                      else 0 for v in lanes]
            mask = sum(bit << i for i, bit in enumerate(chosen))
            after = before+delta*p.expand(mask)
            expected = [v+delta*bit for v, bit in zip(lanes, chosen)]
            assert p.scalar(after) == expected
            crossings = [i for i in range(p.k) if (lanes[i] == 0) != (expected[i] == 0)]
            assert list(p.crossings(before, after)) == crossings
            lane_cases += 1
        profiles.append({'b': b, 'lane_bits': p.f, 'vector_bits': p.width,
                         'illustrative_word_bits': p.w, 'words': p.width//p.w})
    return {'expansion_cases': expansion_cases, 'lane_update_cases': lane_cases,
            'profiles': profiles}


def run_history(b, depth, steps, policy, pattern, seed):
    rng = random.Random(seed)
    m = Model(b)
    root = m.build_tree(depth)
    expected = [0]*(b**(depth+1))
    roots = {root: tuple(expected)}
    m.audit()
    paths = list(itertools.product(range(b), repeat=depth+1))
    for step in range(1, steps+1):
        index = (0 if pattern == 'hot' else
                 (step-1) % len(paths) if pattern == 'cycle' else rng.randrange(len(paths)))
        noop = step % 11 == 0
        new = m.update_tree(root, paths[index], step, noop)
        if not noop:
            expected[index] = step
        roots[new] = tuple(expected)
        if policy == 'all':
            pass  # Transfer the old current pin to the historical root set.
        elif policy == 'current':
            m.unpin(root)
            del roots[root]
        else:
            # Retain a few nonconsecutive versions, then retire old pins.
            if step % 7:
                m.unpin(root)
                del roots[root]
            if len(roots) > 5:
                victim = min(roots)
                m.unpin(victim)
                del roots[victim]
        root = new
        # Duplicate pins must not increment the distinct-header lane counts.
        if step % 3 == 0:
            pinned = rng.choice(list(roots))
            counts = {pid: p.counts for pid, p in m.pages.items()}
            for _ in range(b+3):
                m.pin(pinned)
            assert counts == {pid: p.counts for pid, p in m.pages.items()}
            m.audit()
            for _ in range(b+3):
                m.unpin(pinned)
        live = m.audit()
        if policy == 'current':
            assert live[0] == live[1] == m.next_node
        # Read every retained root for small histories; sample larger ones.
        chosen = list(roots) if len(roots) <= 20 else [min(roots), root, rng.choice(list(roots))]
        for old in chosen:
            assert m.flatten(old) == roots[old]
            m.events['old_image_checks'] += 1
    for old in list(roots):
        m.unpin(old)
    assert m.audit() == (0, 0, 0)
    assert all(h.died for h in m.headers.values())
    # A released root cannot be recovered merely because debug records exist.
    try:
        m.pin(root)
    except AssertionError as error:
        assert str(error) == 'dead headers cannot be resurrected'
    else:
        raise AssertionError('resurrection unexpectedly accepted')
    return {'b': b, 'depth': depth, 'steps': steps, 'policy': policy,
            'pattern': pattern, 'logical_nodes': m.next_node,
            'allocated_pages': len(m.pages), 'events': dict(m.events)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=15112026)
    parser.add_argument('--steps', type=int, default=96)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are the diagnostic: run without -O.')
    if args.steps < 1:
        parser.error('--steps must be positive')
    arithmetic = check_arithmetic(args.seed)
    histories = []
    for b, depth in ((1, 2), (2, 2), (4, 2), (8, 1)):
        for policy in ('current', 'some', 'all'):
            for pattern in ('hot', 'cycle', 'random'):
                histories.append(run_history(b, depth, args.steps, policy, pattern, args.seed))
    result = {'scope': 'finite packed-arithmetic and ownership check; no cryptography or timings',
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'seed': args.seed, 'arithmetic': arithmetic, 'histories': histories}
    encoded = json.dumps(result, indent=2)+'\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded)
    print(json.dumps({'passed': True, 'arithmetic_cases': arithmetic['expansion_cases']+
                      arithmetic['lane_update_cases'], 'histories': len(histories),
                      'steps_per_history': args.steps,
                      'audits': sum(h['events']['audits'] for h in histories)}))


if __name__ == '__main__':
    main()
