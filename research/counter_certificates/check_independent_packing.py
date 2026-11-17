#!/usr/bin/env python3
"""Exact FIFO budget normalization and local Merkle-array update witnesses.

Specified upper budgets and literal array costs, not a general log lower bound,
cryptosystem, RAM implementation or benchmark. All arithmetic is exact.
"""

import argparse
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from itertools import combinations
from math import isqrt
import json
from pathlib import Path

import fifo_buffer_archive as fifo


def positive(x):
    return type(x) is int and x > 0


def power_two(x):
    return positive(x) and not x & (x-1)


@dataclass(frozen=True)
class Profile:
    degree: int
    digest_words: int
    levels: int
    cap: int

    def __post_init__(self):
        if not (power_two(self.degree) and self.degree >= 2 and
                all(positive(x) for x in (self.digest_words, self.levels, self.cap)) and
                max(self.degree, self.digest_words) <= self.cap):
            raise ValueError('profile')

    def check(self, packing, threshold):
        if not (positive(packing) and positive(threshold) and
                max(self.degree, packing) <= threshold <= self.cap):
            raise ValueError('packing/threshold')

    def budgets(self, packing, threshold, full_directory=False):
        self.check(packing, threshold)
        B, t, L, p, b = self.degree, self.digest_words, self.levels, packing, threshold
        # Each complete p-pair chunk also produces a digest of t words.
        update = p+t+L*(1+Fraction(t, p)+Fraction(B*(p+t), b))
        payload = b*(1+Fraction(t, p))
        directory = B if full_directory else B.bit_length()-1
        query = L*(payload+t*(1+directory))
        current_node = payload+B*t
        return update, query, current_node

    def normalize(self, packing, threshold):
        self.check(packing, threshold)
        t, p, b = self.digest_words, packing, threshold
        if p <= t:
            normalized = max(b, t)
        else:
            normalized = max(self.degree, t, (2*b*t+p+t-1)//(p+t))
        self.check(t, normalized)
        return t, normalized

    def best_threshold(self, packing, query_weight, memory_weight):
        """Exact neighboring-integer minimizer of the specified weighted score."""
        if not positive(packing) or packing > self.cap or min(query_weight, memory_weight) < 0:
            raise ValueError('objective')
        lower = max(self.degree, packing)
        denominator = self.levels*query_weight+memory_weight
        if denominator == 0:
            candidates = {self.cap}
        else:
            square = Fraction(self.levels*self.degree*packing, 1)/denominator
            below = isqrt(square.numerator//square.denominator)
            candidates = {min(self.cap, max(lower, x)) for x in (below, below+1)}
        return min((score(self.budgets(packing, b), query_weight, memory_weight), b)
                   for b in candidates)


def score(budgets, query_weight, memory_weight):
    update, query, current = budgets
    return update+query_weight*query+memory_weight*current


def full_chunk_cost_checks(counts):
    # Isolate full chunk emission from root, partial tail and routing costs.
    # Use the FIFO encoder's actual digest bytes for an aligned bulk receive.
    threshold, levels = 128, 32
    for digest_bytes in (16, 32):
        for packing in (1, 2, 4, 8):
            encoder = fifo.Tree(fifo.Profile(16, 1, packing, threshold, digest_bytes))
            node = fifo.Node(0, 1)
            encoder._append_chunks(node, [(i % 2, i) for i in range(threshold)])
            emitted = sum(len(chunk.digest) for chunk in encoder.chunks)
            per_pair = Fraction(emitted, threshold*encoder.p.word_bytes)
            t = digest_bytes//encoder.p.word_bytes
            assert per_pair == Fraction(t, packing)
            profile = Profile(2, t, levels, threshold)
            assert profile.budgets(packing, threshold)[0] >= levels*per_pair
            counts['encoded_full_chunk_width_checks'] += 1


def packing_checks(counts):
    worst = [Fraction(), Fraction(), Fraction()]
    examples = []
    for cap in (8, 16, 32):
        for B in (2, 4, 8, 16):
            if B > cap:
                continue
            for t in (1, 2, 3, 4, 7, 8):
                for L in (1, 2, 7):
                    profile = Profile(B, t, L, cap)
                    cells = []
                    for p in range(1, cap+1):
                        for b in range(max(B, p), cap+1):
                            normalized = profile.normalize(p, b)
                            for full in (False, True):
                                old, new = profile.budgets(p, b, full), profile.budgets(*normalized, full)
                                for i, (a, z) in enumerate(zip(old, new)):
                                    assert z <= 2*a
                                    worst[i] = max(worst[i], z/a)
                                counts['simultaneous_normalizations'] += 1
                            cells.append((p, b, profile.budgets(p, b)))
                    for rho in (Fraction(), Fraction(1, 100), Fraction(1, 7), Fraction(1), Fraction(7)):
                        for omega in (Fraction(), Fraction(1, 16), Fraction(4)):
                            brute = min((score(cost, rho, omega), p, b) for p, b, cost in cells)
                            analytic = min((profile.best_threshold(p, rho, omega)[0], p,
                                            profile.best_threshold(p, rho, omega)[1])
                                           for p in range(1, cap+1))
                            assert analytic == brute
                            fixed_score, fixed_b = profile.best_threshold(t, rho, omega)
                            assert brute[0] <= fixed_score <= 2*brute[0]
                            counts['weighted_exact_optima'] += 1
                            if B == 8 and L == 7 and cap == 32 and t in (1, 4, 8) and omega == 0:
                                examples.append(dict(degree=B, digest_words=t, levels=L, cap=cap,
                                                     query_weight=str(rho), free_score=str(brute[0]),
                                                     free_packing=brute[1], free_threshold=brute[2],
                                                     normalized_score=str(fixed_score),
                                                     normalized_threshold=fixed_b))
    return dict(max_normalized_ratios=list(map(str, worst)), examples=examples)


def ancestor_nodes(leaves, changed):
    """Independent explicit heap paths, including shared ancestors only once."""
    found = set()
    for leaf in changed:
        node = (leaves+leaf)//2
        while node:
            found.add(node)
            node //= 2
    return found


def internal_bound(leaves, changed):
    if not (power_two(leaves) and type(changed) is int and 0 <= changed <= leaves):
        raise ValueError('leaf subset')
    return sum(min(1 << d, changed) for d in range(leaves.bit_length()-1))


def array_score(fields, chunk, digest_words, changes):
    if not (power_two(fields) and power_two(chunk) and chunk <= fields and
            positive(digest_words) and type(changes) is int and 0 <= changes <= fields):
        raise ValueError('array profile')
    leaves, touched = fields//chunk, min(changes, fields//chunk)
    return touched*(2*chunk+digest_words)+3*digest_words*internal_bound(leaves, touched)


def reversal(value, width):
    result = 0
    for _ in range(width):
        result, value = 2*result+(value & 1), value >> 1
    return result


def maximizing_fields(fields, chunk, changes):
    leaves, touched = fields//chunk, min(changes, fields//chunk)
    selected = [reversal(i, leaves.bit_length()-1) for i in range(touched)]
    out = [leaf*chunk for leaf in selected]
    for leaf in selected:
        for offset in range(1, chunk):
            if len(out) == changes:
                return tuple(out)
            out.append(leaf*chunk+offset)
    assert len(out) == changes
    return tuple(out)


def merkle_checks(counts):
    for leaves in (1, 2, 4, 8, 16):
        maxima = [0]*(leaves+1)
        for mask in range(1 << leaves):
            selected = [i for i in range(leaves) if mask >> i & 1]
            actual = len(ancestor_nodes(leaves, selected))
            maxima[len(selected)] = max(maxima[len(selected)], actual)
            assert actual <= internal_bound(leaves, len(selected))
            counts['exhaustive_leaf_subsets'] += 1
        assert maxima == [internal_bound(leaves, c) for c in range(leaves+1)]
    for fields in (1, 2, 4, 8):
        for exponent in range(fields.bit_length()):
            g = 1 << exponent
            for t in (1, 3, 8):
                maxima = [0]*(fields+1)
                for c in range(fields+1):
                    for chosen in combinations(range(fields), c):
                        touched = {x//g for x in chosen}
                        actual = len(touched)*(2*g+t)+3*t*len(ancestor_nodes(fields//g, touched))
                        maxima[c] = max(maxima[c], actual)
                        counts['exhaustive_field_subsets'] += 1
                assert maxima == [array_score(fields, g, t, c) for c in range(fields+1)]
    rows, ratios = [], []
    for log_B in range(1, 13):
        for log_t in range(9):
            B, t = 1 << log_B, 1 << log_t
            P = B*t
            costs = []
            for log_g in range(P.bit_length()):
                g = 1 << log_g
                chosen = maximizing_fields(P, g, t)
                assert len(chosen) == len(set(chosen)) == t and all(0 <= x < P for x in chosen)
                touched = {x//g for x in chosen}
                actual = len(touched)*(2*g+t)+3*t*len(ancestor_nodes(P//g, touched))
                assert actual == array_score(P, g, t, t)
                costs.append((actual, g))
                counts['constructive_update_witnesses'] += 1
            optimum = min(costs)
            # For g<=B, W(2g)-W(g)=t*(2g-3t); for g>=B the
            # score decreases toward the whole-array leaf. No floats needed.
            two_candidates = min((array_score(P, g, t, t), g) for g in {min(B, 2*t), P})
            assert optimum == two_candidates
            assert optimum[0] >= t*(1+log_B)
            proxy = B if B < t else min(B, t*(1+log_B-log_t))
            ratio = Fraction(optimum[0], t*proxy)
            assert 1 <= ratio <= 8
            ratios.append(ratio)
            g = optimum[1]
            rows.append(dict(degree=B, digest_words=t, fields=P, best_chunk=g,
                             copied_word_score=optimum[0],
                             opened_payload_words=2*g,
                             path_digest_words=t*((P//g).bit_length()-1),
                             optimum_ratio=str(ratio)))
            counts['exact_two_candidate_minima'] += 1
    return dict(min_proxy_ratio=str(min(ratios)), max_proxy_ratio=str(max(ratios)), profiles=rows)


def guards(counts):
    bad = [lambda: Profile(3, 1, 1, 8), lambda: Profile(2, True, 1, 8),
           lambda: Profile(2, 9, 1, 8), lambda: Profile(2, 1, 1, 8).normalize(3, 2),
           lambda: Profile(2, 1, 1, 8).best_threshold(0, Fraction(), Fraction()),
           lambda: internal_bound(3, 1), lambda: internal_bound(4, 5),
           lambda: array_score(8, 3, 1, 1), lambda: array_score(8, 2, 1, 9)]
    for call in bad:
        try:
            call()
        except ValueError:
            counts['guard_rejections'] += 1
        else:
            raise AssertionError('guard accepted')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    full_chunk_cost_checks(counts)
    packing = packing_checks(counts)
    merkle = merkle_checks(counts)
    guards(counts)
    result = dict(status='passed', counts=dict(counts), packing=packing, merkle=merkle,
                  timing_run=False, general_log_lower_bound=False,
                  complete_sota=False, actual_byte_protocol=False)
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(data)
    print(data, end='')


if __name__ == '__main__':
    main()
