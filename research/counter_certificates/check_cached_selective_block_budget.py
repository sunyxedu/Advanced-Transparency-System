#!/usr/bin/env python3
"""Literal hybrid schedule and exact movement/geometry diagnostic.

This model deliberately retains bottom arrays and literal histories as test
oracles. It does NOT implement an auditor cache, authenticated upper replay,
transactions, source semantics, or a predecessor operation bound.
"""

import argparse
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
import itertools
import json
from pathlib import Path
import random


@dataclass
class Leaf:
    lo: int
    span: int
    values: dict = field(default_factory=dict)
    level: int = 0


@dataclass
class Upper:
    level: int
    lo: int
    span: int
    children: dict = field(default_factory=dict)
    pending: dict = field(default_factory=dict)
    queues: dict = field(default_factory=dict)
    eligible: OrderedDict = field(default_factory=OrderedDict)


class Model:
    def __init__(self, degree, packing, block):
        assert degree >= 2 and not degree & (degree-1)
        assert packing >= 1 and not packing & (packing-1)
        assert block >= degree and not block & (block-1)
        self.b, self.t, self.s = degree, packing, block
        self.root, self.rows, self.distinct = Leaf(0, 1), 0, 0
        self.uppers, self.leaves = [], [self.root]
        self.heights, self.moves, self.bottom = [], Counter(), Counter()
        self.expected, self.events = {}, Counter()

    def fresh(self, level, lo, span):
        if level == 0:
            assert span == self.s
            node = Leaf(lo, span)
            self.leaves.append(node)
        else:
            node = Upper(level, lo, span)
            self.uppers.append(node)
        return node

    def receive(self, node, incoming, root=False):
        assert len(incoming) == (1 if root else self.t)
        assert len({slot for slot, row in incoming}) == len(incoming)
        assert all(node.lo <= slot < node.lo+node.span for slot, row in incoming)
        if not root:
            assert [row for slot, row in incoming] == sorted(row for slot, row in incoming)
        if type(node) is Leaf:
            for slot, row in incoming:
                assert node.values.get(slot, -1) < row
                node.values[slot] = row
                self.bottom[row] += 1
                assert self.bottom[row] == 1
            self.events['bottom_writes'] += len(incoming)
            self.events['cold_root_writes' if root else 'bottom_batches'] += 1
            return
        self.events['upper_receives'] += 1
        self.events['upper_root_receives'] += int(root)
        child_span = node.span//self.b
        for slot, row in incoming:
            digit = (slot-node.lo)//child_span
            queue = node.queues.setdefault(digit, OrderedDict())
            if slot in node.pending:
                assert node.pending[slot] < row and slot in queue
                queue[slot] = row
                queue.move_to_end(slot)
                self.events['coalesced_values'] += 1
            else:
                queue[slot] = row
                if len(queue) == self.t:
                    assert digit not in node.eligible
                    node.eligible[digit] = None
            node.pending[slot] = row
            self.events['upper_mutations'] += 1
        if len(node.pending) > 2*self.b*self.t:
            assert node.eligible
            digit = next(iter(node.eligible))
            queue = node.queues[digit]
            outgoing = []
            for _ in range(self.t):
                if len(queue) == self.t:
                    del node.eligible[digit]
                slot, row = queue.popitem(last=False)
                assert node.pending.pop(slot) == row
                outgoing.append((slot, row))
                self.moves[row] += 1
                assert self.moves[row] <= self.heights[row]
                self.events['upper_mutations'] += 1
            self.events['forwards'] += 1
            child = node.children.get(digit)
            if child is None:
                child = self.fresh(node.level-1, node.lo+digit*child_span, child_span)
                node.children[digit] = child
            self.receive(child, outgoing)
        assert len(node.pending) <= 2*self.b*self.t

    def assign(self, slot, check=True):
        assert type(slot) is int and 0 <= slot <= self.distinct
        before = len(self.uppers)+len(self.leaves)
        if slot >= self.root.span:
            previous = self.root
            if type(previous) is Leaf and previous.span < self.s:
                assert slot == previous.span
                previous.span *= 2
                self.events['cold_growths'] += 1
            else:
                self.root = self.fresh(previous.level+1, 0, previous.span*self.b)
                self.root.children[0] = previous
                self.events['upper_growths'] += 1
        self.heights.append(self.root.level)
        self.receive(self.root, ((slot, self.rows),), root=True)
        self.expected[slot] = self.rows
        self.distinct += int(slot == self.distinct)
        self.rows += 1
        assert len(self.uppers)+len(self.leaves)-before <= 1
        if check:
            self.audit()

    def audit(self):
        # Full scans below are test oracles, never a claimed online operation.
        seen = set()

        def visit(node):
            assert id(node) not in seen
            seen.add(id(node))
            if type(node) is Leaf:
                return dict(node.values)
            image = {}
            for digit, child in node.children.items():
                assert child.lo == node.lo+digit*(node.span//self.b)
                assert child.span == node.span//self.b and child.level+1 == node.level
                image.update(visit(child))
            all_queued = {}
            for digit, queue in node.queues.items():
                assert list(queue.values()) == sorted(queue.values())
                assert all((slot-node.lo)//(node.span//self.b) == digit for slot in queue)
                all_queued.update(queue)
            assert all_queued == node.pending
            assert set(node.eligible) == {d for d, q in node.queues.items() if len(q) >= self.t}
            for slot, row in node.pending.items():
                assert image.get(slot, -1) < row
                image[slot] = row
            return image

        assert visit(self.root) == self.expected
        assert len(seen) == len(self.uppers)+len(self.leaves)
        assert len({(n.level, n.lo) for n in self.uppers}) == len(self.uppers)
        e, h = self.events, self.root.level
        assert sum(self.bottom.values()) == e['bottom_writes'] <= self.rows
        assert all(c == 1 for c in self.bottom.values())
        assert e['bottom_writes'] == e['cold_root_writes']+self.t*e['bottom_batches']
        assert self.t*e['forwards'] == sum(self.moves.values()) <= sum(self.heights)
        assert e['upper_receives'] == e['upper_root_receives']+e['forwards']-e['bottom_batches']
        assert e['upper_mutations'] == e['upper_root_receives']+self.t*(2*e['forwards']-e['bottom_batches'])
        assert e['upper_root_receives']+e['cold_root_writes'] == self.rows
        ceiling = sum((self.distinct+self.s*self.b**j-1)//(self.s*self.b**j) for j in range(1, h+1))
        assert len(self.uppers) <= ceiling
        assert len(self.leaves) <= max(1, (self.distinct+self.s-1)//self.s)
        assert self.root.span >= self.distinct
        if type(self.root) is Leaf:
            assert self.root.span < 2*max(1, self.distinct) and self.root.span <= self.s
        else:
            assert self.s*self.b**(h-1) < self.distinct <= self.s*self.b**h


def stable_traces(length):
    def visit(prefix, distinct):
        if len(prefix) == length:
            yield tuple(prefix)
            return
        for slot in range(distinct+1):
            yield from visit(prefix+[slot], max(distinct, slot+1))
    yield from visit([], 0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts, profiles = Counter(), []
    for trace in stable_traces(8):
        for b, t, s in ((2, 1, 2), (2, 2, 2), (4, 1, 4)):
            model = Model(b, t, s)
            for slot in trace:
                model.assign(slot)
                counts['exhaustive_original_cuts'] += 1
            counts['exhaustive_profile_traces'] += 1
    for b, t, s in ((2, 1, 2), (4, 1, 4), (4, 2, 4), (8, 2, 8), (8, 4, 64), (4, 4, 16)):
        for kind in ('reverse', 'shuffle', 'hot', 'late_growth'):
            model, rng = Model(b, t, s), random.Random(713+b+17*t+s)
            distinct = max(96, 3*s+5)
            sequence = list(range(distinct))
            for cycle in range(3):
                order = list(range(distinct))
                if kind == 'reverse':
                    order.reverse()
                elif kind == 'shuffle':
                    rng.shuffle(order)
                elif kind == 'hot':
                    order = [i % 3 for i in order]
                else:
                    order = [0]*distinct+list(range(distinct, distinct+13))
                    distinct += 13
                sequence.extend(order)
            for slot in sequence:
                model.assign(slot)
                counts['adversarial_original_cuts'] += 1
            assert model.events['upper_growths'] and model.events['forwards']
            profiles.append(dict(b=b, t=t, block=s, kind=kind, rows=model.rows,
                                 distinct=model.distinct, upper_nodes=len(model.uppers),
                                 lower_blocks=len(model.leaves), events=dict(model.events),
                                 upper_physical_fields=4*b*t*len(model.uppers),
                                 bottom_writes_are_distinct_original_ordinals=True))
    assert any(p['events'].get('bottom_batches', 0) > 5 for p in profiles)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  timing_run=False, claims_complete_sota=False, claims_novelty=False,
                  literal_arrays_and_full_scans_are_test_oracles=True,
                  hash_protocol_implemented=False, cache_transaction_implemented=False,
                  full_source_composition_implemented=False)
    encoded = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
