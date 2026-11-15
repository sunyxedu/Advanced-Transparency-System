#!/usr/bin/env python3
"""Exact word-trie behavior, bounded keys, and one-mismatch accounting."""

import argparse
from bisect import bisect_left
from collections import Counter
import hashlib
import json
from pathlib import Path
import random

from word_trie_locator import WordTrie


def fixture(width, word_bits, values, seed, collide=False, exhaustive=False):
    locator = WordTrie(width, seed, word_bits, collide)
    oracle, checks = [], Counter()

    def query(key):
        before = (locator.exact_probes, locator.ordered_searches, locator.encoded_words)
        place = locator.locate(key)
        index = bisect_left(oracle, key)
        found = index < len(oracle) and oracle[index] == key
        assert (None if place.found is None else place.found.key) == (key if found else None)
        assert (None if place.pred is None else place.pred.key) == (oracle[index-1] if index else None)
        following = index+1 if found else index
        assert (None if place.succ is None else place.succ.key) == (
            oracle[following] if following < len(oracle) else None)
        assert locator.exact_probes-before[0] <= locator.chunks
        assert locator.ordered_searches-before[1] <= 1
        assert locator.encoded_words-before[2] == locator.chunks
        checks['exact_queries'] += 1
        return place, index, found

    for key in values:
        place, index, found = query(key)
        if not found:
            old = locator.old_map_insertions
            nodes = locator.nodes
            locator.insert(key, key, place)
            oracle.insert(index, key)
            assert locator.old_map_insertions-old <= 1
            assert 1 <= locator.nodes-nodes <= locator.chunks
            checks['insertions'] += 1
        if exhaustive:
            for value in range(1 << width):
                query(value)
        locator.check()
        checks['full_state_audits'] += 1
    boundaries = {0, (1 << width)-1}
    for key in oracle:
        boundaries.update(value for value in (key-1, key, key+1) if 0 <= value < 1 << width)
    for key in sorted(boundaries):
        query(key)
    report = locator.accounting()
    assert report['nodes'] <= 1+len(oracle)*locator.chunks
    report.update(width=width, word_bits=word_bits, forced_collision=collide, checks=dict(checks))
    return report, [(item.key, item.value) for item in locator.check()]


def guards():
    checked = 0
    trie = WordTrie(65, 3, 16)
    old = trie.locate(4)
    trie.insert(4, 4, old)
    foreign = WordTrie(65, 9, 16).locate(5)
    for key, where in ((4, old), (4, trie.locate(4)), (5, trie.locate(6)), (5, foreign)):
        try:
            trie.insert(key, key, where)
        except ValueError:
            checked += 1
        else:
            raise AssertionError('invalid handle accepted')
    for key in (-1, 1 << 65, True, b'key'):
        try:
            trie.locate(key)
        except ValueError:
            checked += 1
        else:
            raise AssertionError('invalid key accepted')
    small = WordTrie(257, 4, 8)
    keys = [i << 249 for i in range(9)]
    failed = False
    for key in keys:
        before = (small.nodes, small.count, small.epoch)
        where = small.locate(key)
        try:
            small.insert(key, key, where)
        except ValueError:
            assert before == (small.nodes, small.count, small.epoch)
            small.check()
            failed = True
            checked += 1
            break
    assert failed
    return checked


def run():
    profiles = []
    for width in (1, 5):
        values = list(range(1 << width))
        for order in (values, values[::-1]):
            profiles.append(fixture(width, 8, order+values, 11, exhaustive=True)[0])
    rng = random.Random(67)
    for width, word, count in ((7, 8, 80), (9, 16, 180), (31, 16, 140),
                               (64, 16, 140), (65, 32, 140), (256, 64, 192),
                               (1025, 16, 70)):
        values = [rng.getrandbits(width) for _ in range(count)]
        profiles.append(fixture(width, word, values+values[::3], 19)[0])
    # Nonconstant child fanout at two depths, and a long identical prefix.
    shared = (1 << 509)+(17 << 400)
    cases = [[(i << 240) | j for i in range(70) for j in (1, 2)],
             [shared+i for i in range(160)]]
    equalities = 0
    for values in cases:
        results = [fixture(513, 16, values+values[::5], seed, collide)
                   for seed, collide in ((29, False), (43, False), (59, True))]
        assert results[0][1] == results[1][1] == results[2][1]
        equalities += 2
        profiles.extend(result[0] for result in results)
    assert sum(p['ordered_splits'] for p in profiles) > 0
    assert any(p['forced_collision'] and p['chain_steps'] > p['hash_calls'] for p in profiles)
    checks = Counter()
    for p in profiles:
        checks.update(p['checks'])
    paths = [Path(__file__), Path(__file__).with_name('word_trie_locator.py')]
    return {'profiles': profiles, 'checks': dict(checks),
            'seed_and_collision_transcript_equalities': equalities,
            'guard_rejections': guards(),
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
            'performance_measurement': False,
            'expected_hashing_bound_validated_by_tests': False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = run()
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'profiles': len(result['profiles']), 'checks': result['checks'],
                      'guards': result['guard_rejections']}))


if __name__ == '__main__':
    main()
