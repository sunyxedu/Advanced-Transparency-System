"""Finite oracle-table and query-distance checks for the ordinary CT root model."""

from collections import Counter
from fractions import Fraction
from hashlib import sha256
from itertools import product
from math import isqrt
import json

import check_selective_raw as raw


def tree_root(labels):
    if not labels:
        return sha256(b'').digest()
    if len(labels) == 1:
        return labels[0]
    split = 1 << ((len(labels)-1).bit_length()-1)
    return sha256(b'\x01'+tree_root(labels[:split])+tree_root(labels[split:])).digest()


def swap(table, j):
    result = list(table)
    a, b = 2*j, 2*j+1
    result[a], result[b] = result[b], result[a]
    return tuple(result)


def adaptive_trace(table, advice, seed, budget):
    # The same supplied advice can depend on every honest table value.
    state, answers, touched = seed+advice, [], set()
    for step in range(budget):
        which = state % len(table)
        bit = table[which]
        touched.add(which//2)
        answers.append((which, bit))
        state = 3*state+bit+step+1
    return answers, touched


def classical():
    out = Counter()
    for m in (1, 2, 3, 4):
        all_tables = list(product(range(2), repeat=2*m))
        for j in range(m):
            assert {swap(t, j) for t in all_tables} == set(all_tables)
            out['uniform_table_bijections'] += 1
        for table in all_tables:
            advice = sum((i+1)*v for i, v in enumerate(table))
            for seed in range(3):
                for budget in range(m+1):
                    good, touched = adaptive_trace(table, advice, seed, budget)
                    changed = 0
                    for j in range(m):
                        other, _ = adaptive_trace(swap(table, j), advice, seed, budget)
                        if good != other:
                            assert j in touched
                            changed += 1
                        out['adaptive_hidden_positions'] += 1
                    assert changed <= len(touched) <= budget
    return out


def prefixes():
    out = Counter()
    for m in (1, 2, 7, 13, 35):
        pairs = []
        for i in range(m):
            other = i.to_bytes(4, 'big')
            payload = b'position'+i.to_bytes(4, 'big')
            pairs.append((raw.encode_record([other], payload), raw.encode_record([b'mark'], payload)))
        assert len({x for pair in pairs for x in pair}) == 2*m
        assert all(len(a) == len(b) and raw.decode_labels(a) != raw.decode_labels(b) == [b'mark']
                   for a, b in pairs)
        # Independent raw-leaf domain. These two tables are different functions.
        labels = {x: sha256(b'\x00'+x).digest() for pair in pairs for x in pair}
        good = [labels[a] for a, _ in pairs]
        for j, (a, b) in enumerate(pairs):
            alternate = dict(labels)
            alternate[a], alternate[b] = alternate[b], alternate[a]
            selected = [pair[int(i == j)] for i, pair in enumerate(pairs)]
            assert sum(b'mark' in raw.decode_labels(record) for record in selected) == 1
            actual = [alternate[x] for x in selected]
            assert actual == good
            for cut in range(m+1):
                assert tree_root(good[:cut]) == tree_root(actual[:cut])
                out['identical_true_prefix_roots'] += 1
    return out


def quantum_distances():
    cases = 0
    for m in (4, 16, 64, 256):
        initial = Fraction(1, isqrt(m))
        marked = ordinary = initial
        for queries in range(isqrt(m)+1):
            difference = (initial-marked)**2+(m-1)*(initial-ordinary)**2
            assert marked**2+(m-1)*ordinary**2 == 1
            assert difference <= Fraction(4*queries**2, m)
            average = (-marked+(m-1)*ordinary)/m
            marked, ordinary = 2*average+marked, 2*average-ordinary
            cases += 1
    return cases


if __name__ == '__main__':
    counts = classical()+prefixes()
    counts['finite_search_distances'] = quantum_distances()
    print(json.dumps(dict(counts), sort_keys=True))
