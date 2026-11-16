#!/usr/bin/env python3
"""Check finite budget minima against independent exhaustive enumeration."""

import argparse
from collections import Counter
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path

from buffer_budget_frontier import (Profile, optimize, point,
                                    threshold_candidates, wide_budget)


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError('invalid finite profile accepted')


def brute(profile, counts):
    """Enumerate all b; do not use the optimizer's sqrt or cost constructor."""
    h, t, rho = profile.height, profile.digest_words, profile.queries_per_assignment
    best = None
    for k in range(1, min(profile.max_digit_bits,
                          profile.max_threshold.bit_length()-1)+1):
        depth = 1+len(range(0, h, k))
        for b in range(2**k, profile.max_threshold+1):
            # Count one scalar term, one fanout term and the disclosed pairs
            # separately rather than calling point()/Point.order.
            move = Fraction(depth)
            receive = Fraction(depth*(2**k)*t, b)
            reads = depth*b
            update = move+receive
            mixed = update+rho*reads
            archive = 1+Fraction(depth, t)+Fraction(depth*(2**k), b)
            live = 1+Fraction(b, (2**k)*t)
            item = (mixed, archive, reads, live, k, b)
            if best is None or item < best:
                best = item
            counts['exhaustive_choices'] += 1
    return best


def small_grids(counts):
    for h in range(3, 13):
        for t in (1, 2, 4, 7):
            for cap in (7, 12, 25, 48, 65):
                if cap > 2**h:
                    continue
                for rho in (Fraction(0), Fraction(1, 97), Fraction(1, 13),
                            Fraction(1, 4), Fraction(1), Fraction(3)):
                    p = Profile(h, t, min(h, 6), cap, rho)
                    answer, search = optimize(p)
                    assert answer.order == brute(p, counts)
                    assert answer.total_normalized_words == p.common+answer.order[0]
                    counts['profiles'] += 1
                    counts['pruned_fanouts'] += search['fanouts_pruned']
                    counts['selected_interior_thresholds'] += int(
                        (1 << answer.digit_bits) < answer.threshold < cap)
                    if not rho:
                        assert answer.threshold == cap
                        counts['zero_query_profiles'] += 1
                    for k in range(1, p.last_digit_bits+1):
                        candidates = threshold_candidates(p, k)
                        assert len(candidates) <= 4
                        assert all((1 << k) <= b <= cap for b in candidates)


def exact_ties(counts):
    # Adjacent integer minima differ by rho-A/(s*(s+1)). Perturb that exact
    # tie far below double precision; the answer must still change correctly.
    h, t, s = 256, 1 << 60, (1 << 80)+3
    product = s*(s+1)
    center = Fraction(2*t, product)
    epsilon = Fraction(1, product*product)
    for rate, expected in ((center-epsilon, s+1), (center, s+1),
                           (center+epsilon, s)):
        p = Profile(h, t, 1, s+10, rate)
        best, _ = optimize(p)
        assert best.threshold == expected
        assert best.mixed_variable <= point(p, 1, s).mixed_variable
        assert best.mixed_variable <= point(p, 1, s+1).mixed_variable
        if rate == center:
            assert point(p, 1, s).mixed_variable == point(p, 1, s+1).mixed_variable
        counts['large_integer_tie_cases'] += 1
    for rate, expected in ((Fraction(0), 100), (Fraction(10**30), 2)):
        best, _ = optimize(Profile(64, 1, 1, 100, rate))
        assert best.threshold == expected
        counts['threshold_endpoint_cases'] += 1


def guards(counts):
    bad = [(0, 1, 1, 2, Fraction(1)), (8, False, 1, 2, Fraction(1)),
           (8, 1, 9, 2, Fraction(1)), (8, 1, 1, 1, Fraction(1)),
           (8, 1, 1, 257, Fraction(1)), (8, 1, 1, 2, Fraction(-1)),
           (8, 1, 1, 2, 0.1), (8, 1, 1, 2, 1)]
    for args in bad:
        reject(lambda: Profile(*args))
    p = Profile(8, 1, 3, 20, Fraction(1, 3))
    for k, b in ((0, 2), (4, 16), (2, 3), (1, 21), (True, 2), (1, False)):
        reject(lambda: point(p, k, b))
    for k in (0, 4, True):
        reject(lambda: threshold_candidates(p, k))
    counts['profile_choice_rejections'] += len(bad)+9
    assert Profile(8, 1, 8, 256, Fraction(0)).max_threshold == 256
    for cap_bits in (1, 2, 4):
        limited = Profile(1 << 32, 5, cap_bits, 1 << 20, Fraction(1, 20))
        assert wide_budget(limited)['digit_bits'] == cap_bits
        counts['shared_fanout_limit_checks'] += 1


def symbolic_profiles(counts):
    rows = []
    # These large H are SYMBOLIC height bounds. This does not run a log with
    # 2**H records or estimate finite deployment performance.
    for log_h in (8, 16, 24, 32, 64, 128):
        h = 1 << log_h
        for kind, t in (('one-word', 1),
                        ('slowly-growing-width', (log_h-1).bit_length()),
                        ('linear-history-width', (h+log_h-1)//log_h)):
            for traffic in ('none', 'intermediate', 'dense'):
                rho = {'none': Fraction(0),
                       'intermediate': Fraction(1, t*log_h),
                       'dense': Fraction(4, t)}[traffic]
                p = Profile(h, t, log_h, h**3*t, rho)
                ordinary, search = optimize(p)
                wide = wide_budget(p)
                ratio = ordinary.total_normalized_words/wide['total_normalized_words']
                # Independent feasible b=B*t choices must not beat the minimum.
                for k in range(1, p.last_digit_bits+1):
                    b = (1 << k)*t
                    if b <= p.max_threshold:
                        assert ordinary.order <= point(p, k, b).order
                        counts['symbolic_feasible_comparisons'] += 1
                if traffic == 'intermediate':
                    m_upper = 1+(log_h-1).bit_length()
                    assert ordinary.mixed_variable >= Fraction(h, 2*m_upper)
                    if log_h >= 64:
                        assert ratio > 1
                        counts['intermediate_budget_advantages'] += 1
                    # Add a certificate to EVERY query. This is a different
                    # service contract; the common charge can hide the ratio.
                    lam = h*t
                    cold = rho*lam*h*t
                    cold_ratio = ((ordinary.total_normalized_words+cold)/
                                  (wide['total_normalized_words']+cold))
                    if log_h >= 32:
                        assert abs(cold_ratio-1) < Fraction(1, 100)
                        counts['cold_common_term_masks'] += 1
                    # One publication/constant cold checks per publication:
                    # rounded sufficient q keeps that normalized term within
                    # the stated update budget, independently of rho.
                    amount = Fraction(lam*h*t, t+wide['levels'])
                    q = max(1, -(-amount.numerator//amount.denominator))
                    assert Fraction(lam*h*t, q) <= t+wide['levels']
                    counts['publication_spacing_checks'] += 1
                if traffic == 'dense':
                    assert ratio < 6
                    counts['dense_common_term_bounds'] += 1
                rows.append({'height': h, 'width_kind': kind, 'digest_words': t,
                             'traffic': traffic, 'query_rate': str(rho),
                             'ordinary': ordinary.as_dict(), 'wide': wide,
                             'ordinary_to_wide_budget_ratio': str(ratio),
                             'search': search})
                counts['symbolic_profiles'] += 1
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    counts = Counter()
    small_grids(counts)
    exact_ties(counts)
    guards(counts)
    rows = symbolic_profiles(counts)
    assert counts['selected_interior_thresholds'] > 0 and counts['pruned_fanouts'] > 0
    sources = {p.name: sha256(p.read_bytes()).hexdigest() for p in
               (Path(__file__), Path(__file__).with_name('buffer_budget_frontier.py'))}
    evidence = {'kind': 'finite-exact-upper-budget-frontier-check', 'passed': True,
                'counts': dict(counts), 'symbolic_profiles': rows,
                'source_sha256': sources,
                'not_validated': ['execution lower bounds', 'unbounded theorem',
                                  'SOTA or novelty', 'concrete security',
                                  'practical time or memory', 'raw adapter']}
    args.evidence.write_text(json.dumps(evidence, indent=2, default=str)+'\n')
    print(json.dumps({'passed': True, **counts}, sort_keys=True))


if __name__ == '__main__':
    main()
