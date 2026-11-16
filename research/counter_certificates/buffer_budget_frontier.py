#!/usr/bin/env python3
"""Optimize a declared rational buffer budget, not runtime or cryptography.

All coefficients are normalized to one. Startup, raw bytes, output, role
multiplicity, publication and certificate terms are deliberately separate.
The input height is a logarithmic size bound; no 2**height log is allocated.
"""

import argparse
from dataclasses import dataclass
from fractions import Fraction
import json
from math import isqrt
from pathlib import Path


def positive(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Profile:
    height: int
    digest_words: int
    max_digit_bits: int
    max_threshold: int
    queries_per_assignment: Fraction

    def __post_init__(self):
        if not all(positive(x) for x in (self.height, self.digest_words,
                                        self.max_digit_bits, self.max_threshold)):
            raise ValueError('positive integer profile fields required')
        if self.max_digit_bits > self.height or self.max_threshold < 2:
            raise ValueError('empty or excessive fanout range')
        if (self.max_threshold-1).bit_length() > self.height:
            raise ValueError('threshold exceeds the declared log horizon')
        if (type(self.queries_per_assignment) is not Fraction or
                self.queries_per_assignment < 0):
            raise ValueError('query rate must be a nonnegative exact Fraction')

    @property
    def last_digit_bits(self):
        return min(self.max_digit_bits, self.max_threshold.bit_length()-1)

    @property
    def common(self):
        # ceil(log2(height+2)), without a floating-point logarithm.
        return (self.digest_words + (self.height+1).bit_length() +
                self.queries_per_assignment*self.height*self.digest_words)


@dataclass(frozen=True)
class Point:
    digit_bits: int
    threshold: int
    levels: int
    update_variable: Fraction
    query_variable: int
    archive_digest_units: Fraction
    current_buffer_expansion: Fraction
    mixed_variable: Fraction
    total_normalized_words: Fraction

    @property
    def order(self):
        # Exact ties prefer less archive, then a smaller warm packet.
        return (self.mixed_variable, self.archive_digest_units,
                self.query_variable, self.current_buffer_expansion,
                self.digit_bits, self.threshold)

    def as_dict(self):
        return {key: str(value) if isinstance(value, Fraction) else value
                for key, value in vars(self).items()}


def point(profile, digit_bits, threshold):
    if (not positive(digit_bits) or digit_bits > profile.last_digit_bits or
            not positive(threshold) or
            not (1 << digit_bits) <= threshold <= profile.max_threshold):
        raise ValueError('choice outside the finite profile')
    fanout, t = 1 << digit_bits, profile.digest_words
    levels = 1+(profile.height+digit_bits-1)//digit_bits
    update = levels*(1+Fraction(fanout*t, threshold))
    query = levels*threshold
    mixed = update+profile.queries_per_assignment*query
    return Point(digit_bits, threshold, levels, update, query,
                 1+update/t, 1+Fraction(threshold, fanout*t), mixed,
                 profile.common+mixed)


def threshold_candidates(profile, digit_bits):
    if not positive(digit_bits) or digit_bits > profile.last_digit_bits:
        raise ValueError('fanout outside the finite profile')
    low, high = 1 << digit_bits, profile.max_threshold
    if not profile.queries_per_assignment:
        return (high,)
    squared = Fraction(low*profile.digest_words)/profile.queries_per_assignment
    floor_root = isqrt(squared.numerator//squared.denominator)
    clip = lambda value: min(high, max(low, value))
    return tuple(sorted({low, high, clip(floor_root), clip(floor_root+1)}))


def optimize(profile):
    """Global minimum of this finite supplied expression, with exact ties."""
    best = None
    evaluated, fanouts = 0, 0
    for digit_bits in range(1, profile.last_digit_bits+1):
        # Every later feasible threshold is >= its increasing fanout. The
        # positive update term makes equality here insufficient to tie best.
        lower = profile.queries_per_assignment*(1 << digit_bits)
        if best is not None and lower >= best.mixed_variable:
            break
        fanouts += 1
        for threshold in threshold_candidates(profile, digit_bits):
            candidate = point(profile, digit_bits, threshold)
            evaluated += 1
            if best is None or candidate.order < best.order:
                best = candidate
    assert best is not None
    return best, {'fanouts_considered': fanouts,
                  'fanouts_pruned': profile.last_digit_bits-fanouts,
                  'thresholds_evaluated': evaluated}


def wide_budget(profile):
    """The recorded selective-buffer envelope, with rounded symbolic degree.

    This does not instantiate its allocator, hash suite or fusion operations.
    Small heights use the constant-fanout fallback. Root startup is separate.
    """
    digit_bits = min(profile.last_digit_bits,
                     max(1, (profile.height.bit_length()-1)//4))
    levels = 1+(profile.height+digit_bits-1)//digit_bits
    return {'digit_bits': digit_bits, 'levels': levels,
            'update_variable': Fraction(levels),
            'archive_digest_units': 1+Fraction(levels, profile.digest_words),
            'total_normalized_words': profile.common+levels}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--height', type=int, required=True)
    parser.add_argument('--digest-words', type=int, required=True)
    parser.add_argument('--max-digit-bits', type=int, required=True)
    parser.add_argument('--max-threshold', type=int, required=True)
    parser.add_argument('--query-rate', type=Fraction, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    profile = Profile(args.height, args.digest_words, args.max_digit_bits,
                      args.max_threshold, args.query_rate)
    best, search = optimize(profile)
    evidence = {'kind': 'finite-normalized-upper-budget-optimization',
                'profile': vars(profile), 'ordinary_buffer': best.as_dict(),
                'selective_buffer_budget': wide_budget(profile), 'search': search,
                'excluded_common_terms': ['startup', 'raw bytes', 'output',
                                          'roles', 'publications', 'certificates'],
                'not_proved': ['execution lower bounds', 'SOTA', 'novelty',
                               'security', 'performance']}
    args.evidence.write_text(json.dumps(evidence, indent=2, default=str)+'\n')
    print(json.dumps({'kind': evidence['kind'], 'digit_bits': best.digit_bits,
                      'threshold': best.threshold, **search}))


if __name__ == '__main__':
    main()
