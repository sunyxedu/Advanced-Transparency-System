"""Check native historical split allocations against literal RFC proofs and small exact optima."""

from fractions import Fraction
from functools import lru_cache
from itertools import combinations
from math import log2
from pathlib import Path
from random import Random
from types import SimpleNamespace

from calendar_split import CalendarSplit, date_groups
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


def optimum(weights, budget):
    slots = [0]*len(weights)
    for _ in range(budget):
        j = max(range(len(weights)), key=lambda i: weights[i]/((1+slots[i])*(2+slots[i])))
        slots[j] += 1
    return sum(w/(k+1) for w,k in zip(weights, slots, strict=True))


def measure(dates, masses, stored):
    """Sum every uniform path independently of the placement formula; count all hashes and writes."""
    pins = set(dates)
    @lru_cache(None)
    def subcost(a, w):
        if (a,w) in stored or a == 0 and w in pins:
            return 0
        if w == 1:
            return 1
        k = split_size(w)
        return 1 + subcost(a,k) + subcost(a+k,w-k)
    @lru_cache(None)
    def all_paths(a, w):
        if w == 1:
            return 0, 0
        k = split_size(w)
        left, lp = all_paths(a,k)
        right, rp = all_paths(a+k,w-k)
        fresh = left+right + k*subcost(a+k,w-k)+(w-k)*subcost(a,k)
        fields = lp+rp+w
        return fresh, fields
    totals = [Fraction(0), Fraction(0)]
    for n,m in zip(dates, masses, strict=True):
        for i, v in enumerate(all_paths(0,n)):
            totals[i] += Fraction(m*v, n)
    subcost.cache_clear()
    all_paths.cache_clear()
    return tuple(v/sum(masses) for v in totals)


def literal(dates, stored, *, exhaustive=False):
    pins = set(dates)
    @lru_cache(None)
    def truth(a, w):
        if w == 1:
            return TreeHash.leaf(b'calendar row '+a.to_bytes(8,'big'))
        k = split_size(w)
        return TreeHash.join(truth(a,k),truth(a+k,w-k))
    calls = 0
    def rebuild(a, w):
        nonlocal calls
        if (a,w) in stored or a == 0 and w in pins:
            return truth(a,w)
        calls += 1
        if w == 1:
            return TreeHash.leaf(b'calendar row '+a.to_bytes(8,'big'))
        k = split_size(w)
        return TreeHash.join(rebuild(a,k),rebuild(a+k,w-k))
    rng = Random(757)
    verified = 0
    for n in dates:
        cut = SimpleNamespace(n=n, subroot=rebuild)
        full = SimpleNamespace(n=n, subroot=truth)
        targets = range(n) if exhaustive else {0,n-1,rng.randrange(n)}
        for i in targets:
            before = calls
            path = inclusion_path(cut,i)
            require(path == inclusion_path(full,i), 'original RFC inclusion fields differ')
            verify_inclusion(n,i,truth(i,1),truth(0,n),path)
            if exhaustive:
                yield calls-before, len(path)
            verified += 1
        earlier = dates[:dates.index(n)]
        for m in {n, *(() if not earlier else (rng.choice(earlier),))}:
            path = consistency_path(cut,m)
            require(path == consistency_path(full,m), 'original RFC consistency fields differ')
            verify_consistency(m,n,truth(0,m),truth(0,n),path)
            verified += 1
    truth.cache_clear()
    if not exhaustive:
        yield verified, calls


def small():
    count = 0
    for n in range(1,10):
        for dates in ([n], list(range(1,n+1)), list(range(1,n,3))+[n]):
            masses = [1+(3*n+i)%7 for i in range(len(dates))]
            all_words = set()
            def mark(a, w):
                if (a,w) in all_words:
                    return
                all_words.add((a,w))
                if w > 1:
                    k = split_size(w)
                    mark(a,k)
                    mark(a+k,w-k)
            for d in dates:
                mark(0,d)
            candidates = sorted(all_words-{(0,d) for d in dates})
            for k in range(min(3,len(candidates))+1):
                plan = CalendarSplit.build(dates, masses, k)
                actual = measure(dates, masses, plan.addresses)
                rows = iter(literal(dates, plan.addresses, exhaustive=True))
                measured = [0,0]
                for d,m in zip(dates,masses,strict=True):
                    for _ in range(d):
                        hashes, width = next(rows)
                        measured[0] += Fraction(m*hashes,d)
                        measured[1] += Fraction(m*width,d)
                require(list(rows) == [] and tuple(v/sum(masses) for v in measured) == actual,
                        'cost recursion differs from literal RFC SHA or proof length')
                best = min(sum(measure(dates,masses,c)) for c in combinations(candidates,k))
                objective = optimum(plan.weights,k)
                require(best <= sum(actual) and objective <= 32*(1+best)
                        and sum(actual) <= 64*(1+actual[1]+objective), 'tiny native optimum outside the bounds')
                count += 1
    return count


def cases():
    for m in (16,32,64,128,256):
        dates = [*range(2,2*m+1,2),2*m*m]
        yield f'early releases {m}', dates, [1]*len(dates), 6*m
    for h in (6,8,10,12,14):
        dates = [1 << j for j in range(1,h+1)]
        yield f'geometric mass {h}', dates, [dates[-1]//n for n in dates], h
    yield 'nonperfect issued sizes', [3,137,246,799,1023,1144,2851,32571], [1,9,3,6,18,7,3,1], 117


def main():
    report = {'exact_small': small(), 'cases': {}}
    for name, dates, masses, budget in cases():
        plan = CalendarSplit.build(dates,masses,budget)
        n = dates[-1]
        width = 1
        while 2*(n//width)-(n//width).bit_count() > budget:
            width *= 2
        regular = set()
        for h in range(width.bit_length()-1, n.bit_length()):
            s = 1 << h
            regular.update((i,s) for i in range(0,n-s+1,s))
        results = {}
        for method, addresses in [('regular',regular),('calendar',plan.addresses)]:
            work, output = measure(dates,masses,addresses)
            verified, rehashes = next(literal(dates,addresses))
            results[method] = dict(stored=len(addresses),mean_sha=float(work),mean_fields=float(output),
                                   mean_sha_exact=str(work), verified=verified, sample_sha=rehashes)
        weights = date_groups(dates,masses)[0]
        results['bound_allocation'] = float(optimum(weights,budget))
        results['expected_log'] = sum(w*log2(n+2) for n,w in zip(dates,masses,strict=True))/sum(masses)
        results['budget'] = budget
        report['cases'][name] = results
        print(name, 'regular/calendar', results['regular']['mean_sha'],results['calendar']['mean_sha'],flush=True)
    save_report(Path('tmp/calendar-split-2026-11-29/verified.json'),report)


if __name__ == '__main__':
    main()
