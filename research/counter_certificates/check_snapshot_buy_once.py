#!/usr/bin/env python3
"""Check a scoped rent/buy bound, guards and the charged complete-cost slice."""

import argparse
from collections import Counter
from dataclasses import replace
from fractions import Fraction
from itertools import product
import json
from pathlib import Path

from snapshot_buy_once import BuyOnce


def refused(call, counts):
    try:
        call()
    except ValueError:
        counts['guard_rejections'] += 1
        return
    raise AssertionError('missing guard')


def exhaustive(counts):
    worst = Fraction()
    for length in range(7):
        for quotes in product((0, 1, 2, 7), repeat=length):
            for price in range(9):
                policy = BuyOnce(price, 16)
                for premium in quotes:
                    plan = policy.begin(premium)
                    policy.finish(plan)
                    counts['successful_actions'] += 1
                # Independent offline choice: rent every query or buy at the
                # first query. With nonnegative rents, buying later cannot win.
                offline = min(sum(quotes), price) if quotes else 0
                assert policy.spent <= 2*offline
                assert policy.purchases in (0, 1) and policy.ready == bool(policy.purchases)
                if offline:
                    worst = max(worst, Fraction(policy.spent, offline))
                counts['price_sequences'] += 1
    for events in product(((0, 0), (0, 3), (1, 0), (1, 4), (2, 0), (2, 7)), repeat=5):
        prices, policies, premiums = (2, 7, 11), {}, Counter()
        for cut, fee in events:
            policy = policies.setdefault(cut, BuyOnce(prices[cut], 16))
            policy.finish(policy.begin(fee))
            premiums[cut] += fee
        actual = sum(p.spent for p in policies.values())
        optimum = sum(min(prices[cut], fee) for cut, fee in premiums.items())
        assert actual <= 2*optimum
        counts['interleaved_cut_sequences'] += 1
    return str(worst)


def guards_and_failures(counts):
    for args in ((True, 16), (-1, 16), (128, 8), (1, 1), (1, True)):
        refused(lambda args=args: BuyOnce(*args), counts)
    policy = BuyOnce(10, 8)
    for quote in (-1, True, 256):
        refused(lambda quote=quote: policy.begin(quote), counts)
    rental = policy.begin(3)
    assert rental.action == 'rent'
    refused(lambda: policy.begin(1), counts)
    refused(lambda: policy.finish(replace(rental)), counts)
    policy.finish(rental)
    refused(lambda: policy.finish(rental), counts)
    purchase = policy.begin(9)
    assert purchase.action == 'buy' and not policy.ready
    refused(lambda: policy.finish(purchase, failed_work=1), counts)
    refused(lambda: policy.finish(purchase, accepted=1), counts)
    policy.finish(purchase, accepted=False, failed_work=6)
    assert not policy.ready and policy.spent == policy.rented == 3 and policy.failed_work == 6
    counts['failed_builds_not_installed'] += 1
    purchase = policy.begin(7)
    policy.finish(purchase)
    assert policy.ready and policy.purchases == 1 and policy.spent == 13
    for quote in (0, 255, 1):
        plan = policy.begin(quote)
        assert plan.action == 'query'
        policy.finish(plan)
    assert policy.spent == 13 and policy.failed_work == 6
    # Exhausted or overflowing state rejects without changing the pending job.
    pending = policy.begin(0)
    refused(lambda: policy.finish(pending, accepted=False, failed_work=250), counts)
    assert policy.pending is pending and policy.failed_work == 6
    policy.finish(pending)
    small = BuyOnce(0, 2)
    for _ in range(3):
        small.finish(small.begin(0))
    refused(lambda: small.begin(0), counts)
    counts['finite_counter_boundaries'] += 1


def charged_slice(counts):
    # Exact arithmetic on declared asymptotic proxy budgets, never allocate R
    # records and never claim these unit coefficients are measured constants.
    examples = []
    for H in (256, 512, 1024, 2048, 4096):
        logH = H.bit_length()-1
        t = max(1, (logH-1).bit_length())
        R, width = 1 << H, H*t
        digit = max(1, logH//4)
        B, L = 1 << digit, 1+(H+digit-1)//digit
        q, Q = t*t*H*logH, R//(t*logH)
        E = (R+q-1)//q+1
        base = (R+E)*t+R*L+B*L*t
        publication = (E+1)*width*H*t
        # One producer, three independent replayers; one extra attestation.
        rebuild = 4*(R*t+R*(t+logH)+R*t)+width*H*t
        queries = Q*H*t
        archive = (R+E+B*L+Fraction(R*L, t))*width
        extra_static = R*width+width*width*H
        certificates = (E+1)*width*width+width*width*H
        target_work = Fraction(R*H, logH)
        target_bits = R*width+Fraction(R*H*H, logH)
        examples.append(dict(height=H, digest_words=t, degree=B,
                             total_work_ratio=str(Fraction(base+publication+rebuild+queries,
                                                           target_work)),
                             total_archive_ratio=str((archive+extra_static+certificates)/target_bits)))
        assert base+publication+rebuild+queries <= 20*target_work
        assert archive+extra_static+certificates <= 10*target_bits
        counts['complete_cost_proxy_profiles'] += 1
    return examples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    worst = exhaustive(counts)
    guards_and_failures(counts)
    examples = charged_slice(counts)
    result = dict(status='passed', counts=dict(counts), max_rent_buy_ratio=worst,
                  complete_cost_proxies=examples, timing_run=False,
                  cost_bound_is_for_declared_prices=True,
                  bounded_archive_or_first_query_latency_claimed=False,
                  claims_complete_sota=False)
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(data)
    print(json.dumps({'status': result['status'], 'counts': result['counts'],
                      'max_rent_buy_ratio': worst}))


if __name__ == '__main__':
    main()
