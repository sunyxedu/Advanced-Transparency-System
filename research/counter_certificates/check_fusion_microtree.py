#!/usr/bin/env python3
"""Independent invariants and detached routing for the bounded fusion tree.

Sorting and recursive full-tree walks occur only in this check. Operation
counts describe finite traces; neither they nor Python timings prove a RAM
bound. The short-page authentication composition has its own diagnostic.
"""

import argparse
import bisect
from collections import Counter
import hashlib
import json
from pathlib import Path
import random

from check_dynamic_bit_compression import low_mask
from check_dynamic_fusion_node import Invalid, oracle_controls
from fusion_microtree import MicroProfile, MicroTree, View


def audit(tree, fields, expected):
    p = tree.p
    visited, leaves, physical = set(), [], []

    def visit(identity, parent=0, parent_slot=0):
        assert identity not in visited
        visited.add(identity)
        node = tree.nodes[identity]
        assert node.identity == identity
        assert (node.parent, node.parent_slot) == (parent, parent_slot)
        c = node.control
        assert c.count <= p.fusion.word.k
        if parent:
            assert c.count >= p.minimum
        elif not node.leaf:
            assert c.count >= 2
        order, positions, branch, free = oracle_controls(c.keys, p.fusion)
        active = low_mask(c.count*p.fusion.row_bits)
        assert (c.branch & active, c.free & active) == (branch, free)
        assert c.compression.bits == sum(1 << j for j in positions)
        assert [c.slot(i) for i in range(c.count)] == order
        assert c.used == sum(1 << i for i in order)
        rows, heights = [], []
        for slot in order:
            key = c.keys[slot]
            field = p.get(node.refs, slot)
            assert fields[field] is not None and fields[field][0] == key
            child = p.get(node.children, slot)
            if node.leaf:
                assert child == 0
                rows.append((key, field))
                physical.append(field)
            else:
                child_rows, height = visit(child, identity, slot)
                assert (key, field) == child_rows[0]
                heights.append(height)
                rows.extend(child_rows)
        assert rows == sorted(rows)
        assert len(set(key for key, _ in rows)) == len(rows)
        if node.leaf:
            leaves.append(identity)
            return rows, 1
        assert len(set(heights)) == 1
        return rows, heights[0]+1

    rows, height = visit(tree.root)
    assert height <= p.depth_limit
    assert dict(rows) == {key: field for key, (field, _) in expected.items()}
    assert len(rows) == tree.count == len(expected)
    assert len(physical) == len(set(physical))
    assert sorted(visited)+sorted(tree.free) != []
    assert set(visited).isdisjoint(tree.free) and len(tree.free) == len(set(tree.free))
    assert visited | set(tree.free) == set(range(1, p.pool+1))
    for i in range(1, p.pool+1):
        assert (tree.nodes[i] is not None) == (i in visited)
    for i, identity in enumerate(leaves):
        node = tree.nodes[identity]
        assert node.previous == (leaves[i-1] if i else 0)
        assert node.next == (leaves[i+1] if i+1 < len(leaves) else 0)
    return height


def check_queries(p, body, fields, expected, queries, counts, height):
    view = View(p, body)
    keys = sorted(expected)
    answers = []
    for key in queries:
        reads = []

        def fetch(field):
            reads.append(field)
            assert fields[field] is not None
            return fields[field]

        got = view.query(key, fetch)
        rank = bisect.bisect_right(keys, key)-1
        lower = None if rank < 0 else (keys[rank], expected[keys[rank]][1])
        if lower is not None and lower[0] == key:
            upper = None
        else:
            upper = None if rank+1 == len(keys) else (keys[rank+1], expected[keys[rank+1]][1])
        assert got == (lower, upper), (key, got, lower, upper)
        assert len(reads) == len(set(reads)) and len(reads) <= height+3
        counts['queries'] += 1
        counts['field_reads'] += len(reads)
        counts['maximum_field_reads'] = max(counts['maximum_field_reads'], len(reads))
        answers.append((got, tuple(reads)))
    return answers


def scenario(w, k, capacity, rounds):
    p = MicroProfile.make(w, k, capacity)
    tree = MicroTree(p)
    fields = [None]*capacity
    expected, snapshots = {}, []
    counts = Counter()
    rng = random.Random(w+capacity)
    sequence = 0

    def inspect(capture=False):
        height = audit(tree, fields, expected)
        counts['states'] += 1
        counts['maximum_height'] = max(counts['maximum_height'], height)
        if capture:
            body = tree.capture()
            queries = sorted(set([0, p.fusion.word.mask]+[
                min(p.fusion.word.mask, max(0, key+d))
                for key in sorted(expected)[::max(1, len(expected)//9)] for d in (-1, 0, 1)]))
            answers = check_queries(p, body, fields, expected, queries, counts, height)
            snapshots.append((body, tuple(fields), dict(expected), queries, answers, height))

    def add(key):
        nonlocal sequence
        slot = rng.choice([i for i, value in enumerate(fields) if value is None])
        sequence += 1
        fields[slot] = (key, sequence)
        assert tree.insert(key, slot)
        expected[key] = (slot, sequence)
        counts['insertions'] += 1
        inspect(counts['states'] % 97 == 0)

    def remove(key):
        slot, _ = expected.pop(key)
        assert tree.delete(key)
        fields[slot] = None
        counts['deletions'] += 1
        inspect(counts['states'] % 97 == 0)

    inspect(True)
    for key in range(capacity):
        add(4*key+2)
    inspect(True)
    for key in sorted(expected)[::2]:
        remove(key)
    for key in range(capacity//2):
        add(8*capacity+key)
    for _ in range(rounds):
        keys = sorted(expected)
        if keys and (len(keys) == capacity or rng.randrange(2)):
            key = rng.choice([keys[0], keys[-1], rng.choice(keys)])
            remove(key)
        else:
            key = rng.randrange(32*capacity)
            if key not in expected:
                add(key)
            else:
                assert not tree.insert(key, expected[key][0])
                counts['duplicate_insertions'] += 1
        assert not tree.delete(p.fusion.word.mask)
        counts['absent_deletions'] += 1
    inspect(True)
    for key in sorted(expected):
        remove(key)
    inspect(True)
    event_counts = dict(tree.events)
    assert all(event_counts.get(name, 0) for name in
               ['splits', 'merges', 'redistributions', 'root_growths', 'root_contractions'])
    assert len(tree.free) == p.pool-1
    tree.nodes.clear()
    tree.free.clear()
    fields.clear()
    expected.clear()
    for body, old_fields, old_expected, queries, old_answers, height in snapshots:
        new_answers = check_queries(p, body, old_fields, old_expected, queries, counts, height)
        assert new_answers == old_answers
        counts['detached_query_equalities'] += len(queries)
    counts['captured_bodies'] = len(snapshots)
    return {'word_bits': w, 'arity': k, 'capacity': capacity, 'pool_slots': p.pool,
            'body_bytes': p.body_bytes, 'checks': dict(counts), 'operations': event_counts}


def malformed_checks():
    p = MicroProfile.make(256, 4, 32)
    tree = MicroTree(p)
    values = [(i*2, i) for i in range(20)]
    for i, (key, _) in enumerate(values):
        assert tree.insert(key, i)
    body = tree.capture()
    width = p.word_bytes

    def put(index, value):
        return body[:index*width]+value.to_bytes(width, 'big')+body[(index+1)*width:]

    root = tree.nodes[tree.root]
    slot = root.control.slot(0)
    child_word = p.put(root.children, slot, root.identity)
    root_start = 2+15*(root.identity-1)
    bad = [body[:-1], body+b'\x00', put(0, 0), put(0, p.pool+1),
           put(1, p.capacity+1), put(root_start+1, p.fusion.word.k+1),
           put(root_start+12, child_word)]
    for encoded in bad:
        try:
            View(p, encoded).query(0, values.__getitem__)
        except Invalid:
            pass
        else:
            raise AssertionError('accepted malformed routing body')
    return len(bad)


def run():
    files = [Path(__file__), Path(__file__).with_name('fusion_microtree.py'),
             Path(__file__).with_name('check_dynamic_fusion_node.py')]
    return {'scope': 'balanced local routing and exact detached queries; no timings',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            'profiles': [scenario(256, 4, 96, 500), scenario(4096, 8, 128, 500),
                         scenario(65536, 16, 64, 150)],
            'malformed_rejections': malformed_checks(),
            'limits': ['query fields are immutable fixture inputs here, not yet page proofs',
                       'finite counters do not establish the amortized theorem',
                       'no native speed or complete log/SOTA claim']}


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
