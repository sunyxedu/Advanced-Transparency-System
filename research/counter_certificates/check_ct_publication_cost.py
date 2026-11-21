"""Compare the RFC publication bound to exact expression DAGs, calendars, and standard roots."""

import argparse
from functools import cache
from itertools import combinations
import json
from pathlib import Path
import re
from unittest import TestCase

from ct_cold_disclosure import TreeHash
from ct_publication_cost import Heads, internal_hashes, optimal_calendar, publication_hash_bounds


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


def fixed_counts():
    schedules = extrema = 0
    for start in range(9):
        for length in range(1, 9):
            stop = start+length
            interior = range(start+1, stop)
            old_nodes = expression_nodes(start)
            new_nodes = {t: expression_nodes(t)-old_nodes for t in range(start+1, stop+1)}
            costs = []
            for count in range(length):
                for chosen in combinations(interior, count):
                    cuts = (*chosen, stop)
                    work = len(set().union(*(new_nodes[t] for t in cuts)))
                    assert internal_hashes((start, *cuts, stop), start=start) == work
                    costs.append((set(cuts), work))
                    schedules += 1
            for fixed_count in range(length):
                for fixed in combinations(interior, fixed_count):
                    required = set(fixed)
                    bounds = {}
                    for cuts, work in costs:
                        if required <= cuts:
                            bounds.setdefault(len(cuts), []).append(work)
                    for count, possible in bounds.items():
                        # The already-known start and duplicate mandatory heads add no folds.
                        actual = publication_hash_bounds(start, stop, count, mandatory=(start, *fixed, *fixed, stop))
                        assert actual == (min(possible), max(possible))
                        extrema += 1

    upper = (1 << 64)-1
    assert publication_hash_bounds(upper, upper, 0, mandatory=(upper,)) == (0, 0)
    for h in (1, 7, 31, 63):
        carry = 1 << h
        assert publication_hash_bounds(carry-1, carry, 1) == (h, h)
        if h > 1:
            assert publication_hash_bounds(0, carry, carry) == (carry*h//2,)*2
    assert publication_hash_bounds(upper-1, upper, 1) == (63, 63)
    for start, stop, count, mandatory in ((0, 0, 1, ()), (0, 5, 0, ()), (7, 3, 0, ()),
                                           (0, 5, 2, (1, 2)), (3, 6, 1, (2,)),
                                           (0, 3, True, ()), (0, 1 << 64, 1, ())):
        with TestCase().assertRaises(ValueError):
            publication_hash_bounds(start, stop, count, mandatory=mandatory)
    return dict(window_calendars=schedules, fixed_count_extrema=extrema)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--vectors", type=Path)
    args = parser.parse_args()
    result = calendars()
    result.update(fixed_counts())
    if args.vectors:
        result["upstream_vector_calendars"] = reference_vectors(args.vectors)
    print(json.dumps(result, sort_keys=True))
