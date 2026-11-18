"""Check detached count certificates, their exact word counts and the canonical-shape lower bound."""

import argparse
from dataclasses import replace
import json
from pathlib import Path

from check_vindex_history import NarrowPages, rejected, upstream_adapter
from vindex_cardinality import HeightOpening, measured, prove_count, spine, verify_count
from vindex_history import Gateway, U64


def run_tops(heights):
    return {h for h in heights if h+1 not in heights}


def terminals(proof):
    return 1+sum(1+(len(item.left_siblings) if type(item) is HeightOpening else 0) for item in proof.mountains)


def detached(count, size, start=0):
    positions = tuple(start+2*j for j in range(count))
    fixture = NarrowPages(positions, lambda x: x % 5+1)
    gate = Gateway(fixture.fetch, start, start+size, fixture.root)
    claim, proof = prove_count(gate)
    assert claim == count == verify_count(fixture.root, start, start+size, claim, proof)
    heights = spine(count)
    floor = 1+sum(h+1 for h in run_tops(heights))
    expected = 1+len(heights)+sum(measured(heights))
    assert floor <= terminals(proof) == expected <= 3*floor
    if all(h+1 not in heights for h in heights):
        assert floor == expected
    rejected(verify_count, gate.root, start, start+size, count+1, proof)
    rejected(verify_count, gate.root, start, start+size, count, replace(proof, last=proof.last+1))
    rejected(verify_count, bytes(32), start, start+size, count, proof)
    for i, item in enumerate(proof.mountains):
        if type(item) is HeightOpening:
            shorter = item.left_siblings[:-1] if item.left_siblings else (bytes(32),)
            bad = replace(item, left_siblings=shorter)
            rejected(verify_count, gate.root, start, start+size, count,
                     replace(proof, mountains=(*proof.mountains[:i], bad, *proof.mountains[i+1:])))
    return floor, expected


def possible_counts(heights, known, domain):
    """Enumerate completions by the RFC recursion independently of the bit formula."""
    def actual_spine(n):
        result = []
        while n > 1:
            left = 1
            while 2*left < n:
                left *= 2
            result.append(left.bit_length()-1)
            n -= left
        return result
    answers = []
    for n in range(1, domain+1):
        candidate = actual_spine(n)
        if len(candidate) == len(heights) and all(candidate[i] == h for i, h in enumerate(heights) if h in known):
            answers.append(n)
    return answers


def two_instances(count, height):
    """Compare two genuine tree shapes and ordered lists outside a single unmeasured mountain."""
    original = tuple(range(0, 2*count, 2))
    shape = spine(count)
    block = shape.index(height)
    start = sum(1 << h for h in shape[:block])
    stop = start+(1 << height)
    more = tuple(p for i, x in enumerate(original) for p in ((x, x+1) if start <= i < stop else (x,)))
    assert all(a < b for a,b in zip(more, more[1:])) and more[-1] == original[-1]
    larger = spine(len(more))
    assert tuple(h+int(i==block) for i,h in enumerate(shape)) == larger
    old = new = 0
    for i, (h, expanded) in enumerate(zip(shape, larger)):
        if i != block:
            assert original[old:old+(1<<h)] == more[new:new+(1<<expanded)]
        old += 1 << h
        new += 1 << expanded


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--upstream', type=Path)
    args = parser.parse_args()
    counts, pairs = 0, 0
    for k in range(1, 514):
        detached(k, 2*k, U64-2*k-5 if k%2 else 0)
        heights = spine(k)
        assert possible_counts(heights, measured(heights), 2*k) == [k]
        for top in run_tops(heights):
            two_instances(k, top)
            pairs += 1
        counts += 1
    sharp = []
    for runs in range(1, 9):
        k = 1+sum(1 << (2*j) for j in range(runs))
        lower, actual = detached(k, 2*k)
        assert lower == actual == runs*runs+1
        sharp.append((k,actual))
    evidence = dict(counts=counts, independent_doublings=pairs, exact_alternating=sharp)
    if args.upstream:
        positions = tuple(i*2053 + (i*121 % 31) for i in range(1366))
        end = positions[-1]+2
        with upstream_adapter(args.upstream.resolve(strict=True), positions, end, 65536) as (root, fetch):
            count, proof = prove_count(Gateway(fetch, 0, end, root))
            assert verify_count(root, 0, end, count, proof) == len(positions)
            evidence['upstream'] = dict(count=count, terminals=terminals(proof))
    print(json.dumps(evidence, sort_keys=True))
