#!/usr/bin/env python3
"""Exact cold/live supplied budgets and causal snapshot purchase checks.

This does not instantiate a signer, execute a large log, prove a runtime
lower bound, or establish SOTA. Constants in the cost expressions are fixed
normalizations, not fitted timings. The availability optimizer prices only
literal full-vector purchases and already available later source anchors.
"""

import argparse
from collections import Counter
from fractions import Fraction
from itertools import product
import json
from pathlib import Path

from buffer_budget_frontier import Profile, optimize, wide_budget


def helper_words(t):
    # A current Merkle shard with capacity the next power of two >= t;
    # the body/leaf work is in Profile.common. No new MAC premise is needed.
    return t*(t-1).bit_length()


def certificate_words(height, t, spacing):
    # lambda=height*t in this normalized cost model: one publication and
    # one cold check every spacing assignments, with setup kept separate.
    return Fraction(2*height*t*t, spacing)


def finite_grid(counts):
    for h, t, cap in product((8, 9, 12, 16, 24), (1, 2, 4), (8, 17, 40)):
        spacing = t*t*(h-1).bit_length()
        p = Profile(h, t, min(h, cap.bit_length()-1), cap, Fraction(1, spacing))
        best, _ = optimize(p)
        exact = None
        for digit in range(1, p.last_digit_bits+1):
            depth = 1+len(range(0, h, digit))
            for threshold in range(2**digit, cap+1):
                # Independently sum each cost; do not call point() or the
                # optimizer's square-root candidate selection.
                value = (Fraction(t+(h+1).bit_length()+helper_words(t)+depth)
                    + Fraction(h*t+2*h*t*t+depth*threshold, spacing)
                    + Fraction(depth*(2**digit)*t, threshold))
                exact = value if exact is None else min(exact, value)
                counts['exhaustive_cold_profile_choices'] += 1
        actual = best.total_normalized_words+helper_words(t)+certificate_words(h, t, spacing)
        assert exact == actual
        counts['finite_cold_profiles'] += 1


def symbolic_profiles(counts):
    rows = []
    # h itself is a symbolic log-size. We NEVER allocate 2**h source rows.
    for log_h in (8, 12, 16, 24, 32, 64, 128, 256):
        h = 1 << log_h
        slow = 1 << (((log_h-1).bit_length()-1).bit_length())
        for name, t in (('fixed-one-word', 1), ('fixed-four-words', 4), ('slowly-growing', slow)):
            spacing = t*t*log_h
            rate = Fraction(1, spacing)
            p = Profile(h, t, log_h, h**3*t, rate)
            ordinary, search = optimize(p)
            wide = wide_budget(p)
            cert = certificate_words(h, t, spacing)
            assert cert == Fraction(2*h, log_h)
            common_extra = cert+helper_words(t)
            a = wide['total_normalized_words']+common_extra
            b = ordinary.total_normalized_words+common_extra
            # The previous, more expensive certificate has an extra h in
            # this supplied formula. It can mask a ratio that (1) exposes.
            old_extra = h*cert+helper_words(t)
            old_ratio = ((ordinary.total_normalized_words+old_extra)/
                         (wide['total_normalized_words']+old_extra))
            m = 1+(t*log_h-1).bit_length()
            assert ordinary.mixed_variable >= Fraction(h, 2*m)
            assert a <= Fraction(16*h, log_h)
            if log_h >= 64:
                assert b > a
                counts['large_symbolic_cold_budget_advantages'] += 1
            if log_h >= 12:
                assert abs(old_ratio-1) < Fraction(1, 100)
                counts['old_certificate_masks_in_same_service'] += 1
            # Give the comparator a PACKED full-vector rebuild, priced at
            # D words, even before all-role work/certificates. In the late
            # dense band D >= 2**(h-3), larger than this polynomial rental.
            rental = h*t+ordinary.query_variable+2*h*t*t
            assert rental.bit_length() <= h-3
            counts['packed_rebuild_more_expensive_than_rental'] += 1
            seed_words_per_assignment = rate*t
            assert seed_words_per_assignment <= 1
            counts['signer_state_density_checks'] += 1
            rows.append(dict(log_height=log_h, height=h, width_kind=name, digest_words=t,
                assignments_per_publication=spacing, cold_queries_per_publication=1,
                query_rate=rate, certificate_work_per_assignment=cert,
                private_helper_work_per_assignment=helper_words(t),
                signer_seed_words_per_assignment=seed_words_per_assignment,
                certificate_setup_word_allowance=h*h*t**3,
                certificate_archive_startup_bit_allowance=h**3*t*t,
                ordinary=ordinary.as_dict(), wide=wide, search=search,
                ordinary_complete_normalized_work=b, wide_complete_normalized_work=a,
                ordinary_to_wide_cold_ratio=b/a, old_certificate_ratio=old_ratio,
                ordinary_archive_words_per_assignment=t+ordinary.update_variable,
                wide_archive_words_per_assignment=t+wide['levels']))
            counts['symbolic_profiles'] += 1
    return rows


def purchases(masses, requests, rents, prices):
    """Exact offline minimum subject to ONLINE anchor availability.

    A request is (queried publication index, last currently published index).
    Builds have fixed nonnegative prices and do not expire. Base queries and
    all initial source certificates are common addends, omitted from prices.
    A prepaid build can be postponed to its first covered query, so at most
    one new covering anchor is needed in an optimal transition here.
    """
    n = len(masses)
    assert n and all(type(x) is int and x > 0 for x in masses)
    assert all(x < y for x, y in zip(masses, masses[1:]))
    assert len(prices) == n and len(requests) == len(rents)
    assert all(type(x) is int and x >= 0 for x in (*prices, *rents))
    states, previous_available = {0: 0}, -1
    for (query, available), rent in zip(requests, rents):
        assert type(query) is int and type(available) is int
        assert 0 <= query <= available < n and available >= previous_available
        previous_available = available
        eligible = [a for a in range(available+1)
                    if masses[query] <= masses[a] < 2*masses[query]]
        next_states = {}

        def keep(mask, value):
            next_states[mask] = min(next_states.get(mask, value), value)

        for mask, spent in states.items():
            covered = any(mask >> a & 1 for a in eligible)
            keep(mask, spent+(0 if covered else rent))
            for anchor in eligible:
                if not mask >> anchor & 1:
                    keep(mask | 1 << anchor, spent+prices[anchor])
        states = next_states
    return min(states.values())


def purchase_checks(counts):
    # This general state search permits shared later anchors; it is not an
    # implementation of the simple sum(min(...)) formula being checked.
    for n in range(1, 5):
        masses = tuple(4+i for i in range(n))
        requests = tuple((i, i) for i in range(n))
        for rent in product((1, 2, 4), repeat=n):
            for prices in product((1, 3, 7), repeat=n):
                optimum = purchases(masses, requests, rent, prices)
                assert optimum == sum(min(r, p) for r, p in zip(rent, prices))
                counts['live_tip_purchase_sequences'] += 1
    masses, prices, rent = (4, 5, 6, 7), (2, 3, 4, 5), (10,)*4
    live = purchases(masses, tuple((i, i) for i in range(4)), rent, prices)
    frozen = purchases(masses, tuple((i, 3) for i in range(4)), rent, prices)
    assert live == 14 and frozen == 5
    counts['frozen_later_anchor_sharing_control'] += 1
    repeated = purchases((4, 5), ((0, 0), (0, 0), (1, 1), (1, 1)), (2,)*4, (3, 3))
    assert repeated == 6 < 8
    counts['same_cut_multiple_query_exclusion'] += 1
    for args in (
        ((4, 5), ((1, 0),), (1,), (2, 3)),
        ((4, 5), ((0, 1), (0, 0)), (1, 1), (2, 3)),
        ((4, 4), ((0, 0),), (1,), (2, 3)),
        ((4, 5), ((0, 0),), (1,), (-1, 3)),
    ):
        try:
            purchases(*args)
        except AssertionError:
            counts['invalid_availability_or_price_rejections'] += 1
        else:
            raise AssertionError('invalid purchase problem accepted')
    return dict(live_tip_cost=live, frozen_stream_cost=frozen,
                repeated_same_cut_cost=repeated)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert __debug__, 'Run without -O.'
    counts = Counter()
    finite_grid(counts)
    rows = symbolic_profiles(counts)
    purchases_result = purchase_checks(counts)
    result = dict(passed=True, kind='conditional-cold-live-upper-budget-comparison',
        counts=dict(counts), symbolic_profiles=rows, purchase_controls=purchases_result,
        stronger_certificate_instantiated=False, actual_execution_separation_proved=False,
        all_general_comparators_covered=False, complete_sota_confirmed=False,
        novelty_claimed=False, timing_run=False,
        excluded_from_numerical_scores=['actual raw/output bytes', 'role multiplicity',
            'data structure and certificate startup (reported separately)',
            'failures beyond bounded-retry assumption', 'other public proof formats',
            'incremental/coalesced/delta snapshot constructions'])
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True, default=str)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts), purchase_controls=purchases_result), indent=2))


if __name__ == '__main__':
    main()
