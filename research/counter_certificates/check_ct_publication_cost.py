"""Compare the RFC publication bound to exact expression DAGs, calendars, and standard roots."""

import argparse
from functools import cache
from itertools import combinations
import json
from pathlib import Path
import re
from unittest import TestCase

from ct_cold_disclosure import TreeHash
from ct_publication_cost import Heads, internal_hashes, optimal_calendar


class CountedHash:
    empty = TreeHash.empty
    leaf = staticmethod(TreeHash.leaf)

    def __init__(self):
        self.joins = 0

    def join(self, left, right):
        self.joins += 1
        return TreeHash.join(left, right)


def expression_nodes(stop):
    nodes = set()

    def build(left, right):
        if right-left > 1:
            nodes.add((left, right))
            split = left+(1 << ((right-left-1).bit_length()-1))
            build(left, split)
            build(split, right)

    build(0, stop)
    return nodes


@cache
def slow_root(records):
    if not records:
        return TreeHash.empty
    if len(records) == 1:
        return TreeHash.leaf(records[0])
    split = 1 << ((len(records)-1).bit_length()-1)
    return TreeHash.join(slow_root(records[:split]), slow_root(records[split:]))


def check(required, records):
    domain = CountedHash()
    writer = Heads(domain, retain=True)
    inserted = 0
    nodes = set()
    for stop in required:
        for record in records[inserted:stop]:
            writer.append(record)
        root = writer.publish()
        assert root == slow_root(records[:stop])
        assert writer.publish() == root
        nodes.update(expression_nodes(stop))
        assert domain.joins == len(nodes)
        inserted = stop
    assert domain.joins == internal_hashes(required)
    assert sum(map(len, writer.directory.layers)) == 2*inserted-inserted.bit_count()


def calendars():
    records = tuple(i.to_bytes(2, 'big') for i in range(256))
    tested = placements = 0
    for size in range(1, 13):
        costs = []
        for mask in range(1 << (size-1)):
            cuts = tuple(t for t in range(1, size) if mask & (1 << (t-1)))+(size,)
            check(cuts, records)
            gap = max(b-a for a, b in zip((0,)+cuts, cuts))
            costs.append((set(cuts), gap, internal_hashes(cuts)))
            tested += 1
        for gap in range(1, size+1):
            for fixed in ((), (1,), (size//2 or 1, size), (1, size//2 or 1, size)):
                for price in (0, 1, 9):
                    cuts = optimal_calendar(size, gap, fixed, publication_cost=price)
                    best = min((cost+price*len(used), len(used)) for used, lag, cost in costs
                               if lag <= gap and set(fixed) <= used)
                    assert (internal_hashes(cuts)+price*len(cuts), len(cuts)) == best
                    assert cuts[-1] == size and set(fixed) <= set(cuts)
                    assert all(b-a <= gap for a, b in zip((0,)+cuts, cuts))
                    placements += 1
    for h in range(9):
        size = 1 << h
        for k in range(h+1):
            gap = 1 << k
            blocks = size//gap
            cost = size-blocks+blocks*(h-k)//2
            assert internal_hashes(range(gap, size+1, gap)) == cost
            assert internal_hashes(optimal_calendar(size, gap)) == cost
            placements += 1
        check((0, *range(1, size+1), size), records)
    tests = TestCase()
    assert not optimal_calendar(0, 1, [0])
    assert internal_hashes([0, 0]) == 0
    for cuts in ((2, 1), (-1,), (True,), (1.5,)):
        with tests.assertRaises(ValueError):
            internal_hashes(cuts)
    for args in ((5, 0), (-1, 1), (5, 2, [6])):
        with tests.assertRaises(ValueError):
            optimal_calendar(*args)
    return dict(cut_sets=tested, minimizing_calendars=placements)


def reference_vectors(path):
    text = path.read_text()

    def values(function):
        body = text.split('func '+function+'()', 1)[1].split('\n}', 1)[0]
        return tuple(bytes.fromhex(h) for h in re.findall(r'hd\("([a-f0-9]*)"\)', body))

    records = values("LeafInputs")
    roots = values("EmptyRootHash")+values("RootHashes")
    assert len(records) == 8 and len(roots) == 9
    tested = 0
    for count in range(1, len(roots)+1):
        for wanted in combinations(range(len(roots)), count):
            domain = CountedHash()
            writer = Heads(domain)
            end = 0
            for stop in wanted:
                for record in records[end:stop]:
                    writer.append(record)
                assert writer.publish() == roots[stop]
                end = stop
            assert domain.joins == internal_hashes(wanted)
            tested += 1
    return tested


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vectors", type=Path)
    args = parser.parse_args()
    result = calendars()
    if args.vectors:
        result["upstream_vector_calendars"] = reference_vectors(args.vectors)
    print(json.dumps(result, sort_keys=True))
