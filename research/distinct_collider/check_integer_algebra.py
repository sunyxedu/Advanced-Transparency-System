#!/usr/bin/env python3
"""Exact finite checks for the odd multiply-shift covering derivation.

Complete seed enumeration is a diagnostic of finite instances, not a proof
by experiment of the asymptotic probability theorem. No timings are reported.
"""

import argparse
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path


def valuation(x, w):
    return w if x == 0 else (x & -x).bit_length() - 1


def parity_law(counts):
    for w, k in [(2, 2), (3, 2), (4, 2), (3, 3)]:
        Q = 1 << w
        for frequencies in product(range(Q), repeat=k):
            if not any(frequencies):
                continue
            t = min(valuation(h, w) for h in frequencies)
            parity = sum(h >> t for h in frequencies) & 1
            observed = Counter(sum(h * a for h, a in zip(frequencies, multipliers)) % Q
                               for multipliers in product(range(1, Q, 2), repeat=k))
            expected_values = {v << t for v in range(parity, Q >> t, 2)}
            assert set(observed) == expected_values
            assert len(set(observed.values())) == 1
            counts['exact_odd_dot_product_distributions'] += 1


def kernel_masses(counts):
    for w in range(2, 10):
        Q = 1 << w
        for r in range(1, w):
            m = Q >> (r + 1)
            delta = Fraction(m, Q)
            for j in range(w + 1):
                modulus = Q >> j
                residues = Counter(u % modulus for u in range(m))
                pairs = sum(value * value for value in residues.values())
                mass = Fraction(pairs, m * (1 << j))
                assert mass == max(Fraction(1, 1 << j), delta)
                counts['exact_kernel_frequency_mass_checks'] += 1
            for k in range(2, 8):
                # Tail-sum identity for 2^min_valuation, excluding zero.
                weight = 1 - delta ** k
                weight += sum((1 << (j - 1)) * (Fraction(1, 1 << (j * k)) - delta ** k)
                              for j in range(1, r + 1))
                assert 0 <= weight <= 2
                counts['exact_product_valuation_bounds'] += 1


def covering(counts):
    cases = []
    profiles = [(w, 2, 1) for w in range(4, 9)] + [(6, 2, 2), (6, 3, 1)]
    for w, k, r in profiles:
        Q = 1 << w
        seeds = list(range(1, Q, 2))
        tables = {a: tuple(((a * x) % Q) >> (w - r) for x in range(Q)) for a in seeds}
        delta = Fraction(1, 1 << (r + 1))
        for U in [Q // 2, Q]:
            threshold = U * delta ** k / 2
            forbidden = (threshold.numerator - 1) // threshold.denominator
            assert 0 <= forbidden < threshold
            expectation = Fraction(4, Q)
            if U != Q:
                # ln(Q)=w ln(2) <= w makes the check wholly rational.
                expectation += Fraction(2 * (1 + w), U)
            bound = 2 * delta ** (-k) * expectation
            bad, total, minimum = 0, 0, U
            occupancy_histogram = Counter()
            for multipliers in product(seeds, repeat=k):
                rows = [tables[a] for a in multipliers]
                bins = [0] * (1 << (r * k))
                for x in range(U):
                    signature = sum(row[x] << (i * r) for i, row in enumerate(rows))
                    bins[signature] += 1
                smallest = min(bins)
                assert sum(bins) == U
                minimum = min(minimum, smallest)
                bad += smallest <= forbidden
                total += 1
                occupancy_histogram[smallest] += 1
            probability = Fraction(bad, total)
            assert probability <= bound
            counts['exhaustive_integer_seed_tuples'] += total
            counts['direct_query_evaluations'] += U * total
            cases.append(dict(w=w, k=k, r=r, U=U, forbidden=forbidden,
                              full_period=U == Q, seed_tuples=total, deficient=bad,
                              exact_failure_probability=[probability.numerator, probability.denominator],
                              rational_failure_bound=[bound.numerator, bound.denominator],
                              nonvacuous_bound=bound < 1, minimum_bucket_occupancy=minimum,
                              minimum_occupancy_distribution=dict(sorted(occupancy_histogram.items()))))
    assert any(case['nonvacuous_bound'] for case in cases)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    counts = Counter()
    parity_law(counts)
    kernel_masses(counts)
    cases = covering(counts)
    result = dict(counts=dict(counts), cases=cases,
                  finite_seed_spaces_exhausted=True, approximate_fourier_arithmetic=False,
                  probability_theorem_proved_by_experiment=False,
                  authenticated_log_executed=False, timings=False, sota_improvement=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(counts=dict(counts), cases=len(cases),
                         nonvacuous_cases=sum(case['nonvacuous_bound'] for case in cases)), sort_keys=True))


if __name__ == '__main__':
    main()
