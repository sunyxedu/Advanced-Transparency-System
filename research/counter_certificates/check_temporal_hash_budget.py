#!/usr/bin/env python3
"""Exact cost screen for retained sublinear hash-function tables.

No hash family is implemented, sampled or authenticated here. The independence
and graph bounds are conditional mathematics, not an experiment establishing
those hypotheses for SHA-256, double tabulation or a quantum adversary.
"""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import json
from pathlib import Path

from temporal_manifest_model import births
from temporal_manifest_wire import interval


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def ceil_log(value):
    assert value > 0
    return (value-1).bit_length()


def root_capacity(mass, degree):
    return 1 << ((ceil_log(mass)+degree-1)//degree)


def exact_total(radix, count, degree):
    child, total = 1, 0
    while child <= count:
        parents, remainder = divmod(count, radix*child)
        partial = remainder//child
        one_parent = (root_capacity(radix*child, degree)
                      +2*sum(root_capacity(r*child, degree) for r in range(1, radix)))
        total += parents*one_parent+sum(root_capacity(r*child, degree) for r in range(1, partial+1))
        child *= radix
    return total


def envelope_per_event(a, degree):
    """Sum the upper-bound geometric series in groups of degree levels."""
    radix = 1 << a
    coefficient = sum((Fraction(1 << ((a*r+degree-1)//degree), radix**(r-1))
                       for r in range(1, degree+1)), Fraction())
    return 2*coefficient/(1-Fraction(1, radix**(degree-1)))


def character_width(distinct):
    # A 2-universal universe reduction into at least 48*d^2 values,
    # followed by c=8 input characters and D=64 output characters.
    reduced_bits = ceil_log(48*distinct*distinct)
    return reduced_bits, (reduced_bits+7)//8


def graph_budget(distinct):
    # A cycle longer than ell contains an ell-edge simple path. The
    # 2*d*(d/s)^(ell-1) path bound applies when ell-wise independence holds.
    ell = ceil_log(48*distinct)+1
    short_cycles = sum((Fraction(1, 2*k*4**k) for k in range(1, ell//2+1)), Fraction())
    long_path = Fraction(2*distinct, 1 << (ell-1))
    prehash = Fraction(distinct*(distinct-1), 2*(1 << ceil_log(48*distinct*distinct)))
    assert short_cycles <= Fraction(1, 6)
    assert long_path <= Fraction(1, 24)
    assert prehash <= Fraction(1, 96)
    # The final term is a REQUIRED bound on the first tabulation's bad
    # expansion probability. It is not proved for these finite sizes here.
    conditional_failure = short_cycles+long_path+prehash+Fraction(1, 96)
    assert conditional_failure < Fraction(1, 4)
    return ell, conditional_failure


def check_archives(cases):
    reports = []
    for a in range(1, 7):
        profile, radix = [128, a, 'a1'*32], 1 << a
        retained = {degree: 0 for degree in (2, 4)}
        phi_cells = 0
        for end in range(1, 1026):
            for ref in births(profile, end):
                begin, stop = interval(profile, ref)
                mass = stop-begin
                for degree in retained:
                    retained[degree] += root_capacity(mass, degree)
                _, bits = character_width(mass)
                phi_cells += 1 << bits
                assert 1 << bits <= 2*root_capacity(mass, 4)
                cases['rounded_character_bounds'] += 1
            for degree, actual in retained.items():
                assert actual == exact_total(radix, end, degree)
                assert actual <= end*envelope_per_event(a, degree)
                cases['prefix_helper_cost_identities'] += 1
            assert phi_cells <= 2*retained[4]
        reports.append(dict(radix=radix, events=end,
                            square_root_units=retained[2], fourth_root_units=retained[4],
                            alphabet_units=phi_cells))
    return reports


def symbolic(cases):
    reports = []
    for source_log in (8, 16, 32, 64, 128, 256, 512, 1024, 2048):
        distinct = 1 << source_log  # Arithmetic only: no corresponding table.
        reduced, bits = character_width(distinct)
        ell, probability = graph_budget(distinct)
        # Theorem 1's sufficient k is Phi^(1/(5*c)), c=8. Compare exact
        # integers without taking rounded fractional powers.
        independence_size_condition = (1 << bits) >= ell**40
        reports.append(dict(log2_distinct=source_log, reduced_universe_bits=reduced,
                            character_bits=bits, required_independence=ell,
                            sufficient_independence_size_condition=independence_size_condition,
                            conditional_failure_bound=[probability.numerator, probability.denominator],
                            expansion_probability_certified=False,
                            endpoint_character_lookups=72))
        cases['symbolic_independence_size_checks'] += 1
    assert all(not row['sufficient_independence_size_condition'] for row in reports if row['log2_distinct'] <= 64)
    assert reports[-1]['sufficient_independence_size_condition']
    for distinct in range(1, 4097):
        graph_budget(distinct)
        cases['conditional_graph_bound_checks'] += 1
    # A per-table sublinear word term is eventually below the main A/a
    # archive factor. Check the sufficient rounded inequality in large
    # symbolic profiles; do not extend it to every small radix.
    for a in (4, 8, 16, 32, 64, 128):
        for degree in (2, 4):
            coefficient = envelope_per_event(a, degree)
            assert coefficient <= 32*Fraction(1 << a, a)
            cases['symbolic_archive_absorption_checks'] += 1
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'temporal-hash-budget-evidence.json')
    args = parser.parse_args()
    names = ('check_temporal_hash_budget.py', 'temporal_manifest_model.py', 'temporal_manifest_wire.py')
    fingerprints = {str((HERE/name).relative_to(REPO)): hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                    for name in names}
    result = dict(kind='temporal-sublinear-hash-representation-cost-screen', passed=False,
                  sources_sha256=fingerprints,
                  scope='Exact retained helper counts, rounded alphabet capacities, conditional finite-independence graph bounds and explicit failure of the conservative independence-size condition at <=64-bit counts',
                  limits='No instantiated hash family, cryptographic security proof, certified finite expansion probability, table allocation, authentication implementation, runtime benchmark or SOTA claim.',
                  primary_source=dict(url='https://arxiv.org/pdf/1311.3121', sections='Theorem 1 and Lemma 2',
                                      use='Sufficient independence formula only; no sampled family is certified by this screen.'),
                  decision='Do not replace the existing endpoint implementation with the conservative 8/64-character family on the strength of this arithmetic screen.')
    cases = Counter()
    try:
        result['archives'] = check_archives(cases)
        result['symbolic_profiles'] = symbolic(cases)
        for name, expected in fingerprints.items():
            assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == expected
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        result['cases'] = dict(sorted(cases.items()))
        args.evidence.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(passed=True, cases=result['cases'], evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
