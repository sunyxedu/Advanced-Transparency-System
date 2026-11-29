"""Exhaust exact compact RFC responses under date-dependent uniform batch widths."""

from fractions import Fraction
from functools import lru_cache
from itertools import combinations, product
from math import comb
from pathlib import Path
from random import Random

from batch_calendar_split import BatchCalendarSplit, budget_chords, invest_segments
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_history import verify_raw_records


def check_chords():
    checked = 0
    for seed in range(8):
        rng = Random(seed)
        groups = [{1 << j: Fraction(rng.randrange(1,19),rng.randrange(1,13)) for j in range(3)}
                  for _ in range(3)]
        def cost(allocation):
            return sum(m*r/(r+k) for g,k in zip(groups,allocation,strict=True) for r,m in g.items())
        segments = budget_chords(groups,16)
        previous = [0]*len(groups)
        for k in range(17):
            selected = invest_segments(segments,3,k)
            require(sum(selected) == k and all(i <= j for i,j in zip(previous,selected,strict=True)),
                    'chord investments do not grow monotonically')
            optimum = min(cost((a,b,k-a-b)) for a in range(k+1) for b in range(k-a+1))
            require(optimum <= cost(selected) <= 2*optimum, 'chord selection missed its approximation bound')
            checked += 1
            previous = selected
    return checked


def check_wire(profiles, budget, *, sample=None):
    archive = BatchCalendarSplit.build(profiles,budget)
    dates = {n for n,_,_ in profiles}
    def body(i):
        return b'original batch row '+i.to_bytes(8,'big')
    @lru_cache(None)
    def truth(a,w):
        if w == 1:
            return TreeHash.leaf(body(a))
        k = split_size(w)
        return TreeHash.join(truth(a,k),truth(a+k,w-k))
    calls = 0
    def read(a,w):
        nonlocal calls
        if (a,w) in archive.addresses or a == 0 and w in dates:
            return truth(a,w)
        calls += 1
        if w == 1:
            return TreeHash.leaf(body(a))
        k = split_size(w)
        return TreeHash.join(read(a,k),read(a+k,w-k))
    verified = 0
    work = fields = Fraction(0)
    total = sum(m for _,_,m in profiles)
    rng = Random(415)
    for n,r,mass in profiles:
        full = sample is None or comb(n,r) <= sample
        count = comb(n,r) if full else sample
        queries = combinations(range(n),r) if full else (sorted(rng.sample(range(n),r)) for _ in range(count))
        joined = fresh = 0
        for targets in queries:
            records, siblings = [], []
            before = calls
            def outside(a,w):
                value = read(a,w)
                require(value == truth(a,w), 'misreconstructed opaque field')
                siblings.append(value)
            visit(n,[(p,p+1) for p in targets],outside,
                  lambda i: records.append(body(i)),lambda x,y: None)
            packet = verify_raw_records(n,truth(0,n),targets,tuple(records),tuple(siblings))
            require(tuple(i for i,_ in packet) == tuple(targets), 'changed returned source ordinals')
            joined += len(siblings)
            fresh += calls-before
            verified += 1
        work += Fraction(mass*fresh,count*total)
        fields += Fraction(mass*joined,count*total)
    truth.cache_clear()
    return dict(budget=budget, stored=len(archive.addresses), verified=verified,
                mean_sha=str(work), mean_frontier=str(fields))


def main():
    report = dict(chord_checks=check_chords(), small=[], correlated=[])
    for n, k in product((6,9,12), (0,3,8,15)):
        profiles = [(d,r,1+(d*r)%5) for d in {2,n-2,n} for r in range(1,d//2+1)]
        report['small'].append(check_wire(profiles,k))
    for k in (32,128,512):
        profiles = [(13,1,7), (53,12,9), (157,2,1), (3001,1,4), (3001,250,2), (12693,37,1)]
        report['correlated'].append(check_wire(profiles,k,sample=24))
    save_report(Path('tmp/calendar-split-2026-11-29/batches.json'),report)
    print('chord checks',report['chord_checks'],'original compact proofs',
          sum(row['verified'] for row in report['small']+report['correlated']))


if __name__ == '__main__':
    main()
