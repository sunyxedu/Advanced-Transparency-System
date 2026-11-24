"""Compare interval and fractional certificates to direct local tables and exhaustive global retention."""

from bisect import bisect_right
import argparse
from hashlib import sha256
from itertools import permutations
from pathlib import Path
from types import SimpleNamespace

from check_matched_vindex_pages import CASES, save_report
from check_vindex_dated_storage import LARGE, OLD
from native_bounded_cache import bounds
from native_literal_date_certificate import Certificate
from native_literal_period_prices import refine
from native_literal_one_join_lp import calculate, model, verify_certificate
from packed_digit_runs import require
from vindex_dated_plan import NativePlan


def fixture():
    sites = [[1,2,3,4,5], [1,2,4], [1,3,5]]
    j = sum(map(len,sites))
    starts = [0,len(sites[0]),len(sites[0])+len(sites[1])]
    pairs = [(starts[1]+bisect_right(sites[1],e)-1, starts[2]+bisect_right(sites[2],e)-1) for e in sites[0]]
    pairs.extend([(j,j+1)]*len(sites[1])+[(j+2,j+3)]*len(sites[2]))
    return SimpleNamespace(epochs=5, pairs=pairs, branch_starts=starts,site_epochs=sites,root_ids=[0,1,2,3,4,5])


def run():
    h = fixture()
    n = len(h.pairs)
    for t in (0,1,2):
        c = Certificate(h,t)
        feasible = [[] for _ in range(h.epochs)]
        global_best = n+1
        for mask in range(1 << n):
            _,worst = bounds(h.pairs,bytearray(mask >> v & 1 for v in range(n)))
            for i,u in enumerate(c.roots[1:]):
                if worst[u] <= t:
                    feasible[i].append(mask)
            if all(worst[u] <= t for u in c.roots[1:]):
                global_best = min(global_best,mask.bit_count())
        best = c.best_order()
        all_prices = []
        for seq in permutations(range(1,h.epochs+1)):
            owner = [next(e for e in seq if lo <= e <= hi) for lo,hi in zip(c.birth,c.end,strict=True)]
            prices = []
            for e,choices in enumerate(feasible,1):
                charge = sum(1 << v for v,tax_at in enumerate(owner) if tax_at == e)
                prices.append(min((m & charge).bit_count() for m in choices))
            require(c.evaluate(seq) == (sum(prices),prices), 'incorrect independent date certificate')
            all_prices.append(sum(prices))
        require(c.evaluate(best)[0] == max(all_prices) <= global_best, 'incorrect strongest priority')
        for mode,result in c.fractional(best).items():
            scale = result['units']
            direct = []
            for e,choices in enumerate(feasible,1):
                prices = []
                for lo,hi in zip(c.birth,c.end,strict=True):
                    if not lo <= e <= hi:
                        prices.append(0)
                    elif mode == 'uniform':
                        prices.append(scale//(hi-lo+1))
                    else:
                        owner = next(z for z in best if lo <= z <= hi)
                        prices.append(scale//2//(hi-lo+1)+(scale//2 if e == owner else 0))
                direct.append(min(sum(p for v,p in enumerate(prices) if m >> v & 1) for m in choices))
            require(direct == result['fees'] and result['words'] <= global_best, 'invalid weighted lower certificate')
        uniform = c.uniform()
        require(uniform['words'] == c.fractional(best)['uniform']['words'], 'DAG or repeated snapshot fee differs')
        priced = refine(h,t,groups=3,rounds=4,units=120)
        require(max(priced['all_bounds']) == priced['words'] <= global_best, 'incorrect period certificate')
        if t == 1:
            h.branch_rows = n
            h.hashes = [sha256(bytes([i])).digest() for i in range(n)]
            h.identity = sha256(b'one-join-small-native').digest()
            A,rhs,upper,want = model(h)
            import numpy as np
            for mask in range(1 << n):
                missing = (1-np.asarray([mask >> i & 1 for i in range(n)]))*want[:n]
                worst = [0]*(n+1)
                for v,(a,b) in reversed(list(enumerate(h.pairs))):
                    a,b = min(a,n),min(b,n)
                    worst[v] = max(worst[a]+(missing[b] if b < n else 0),
                                   worst[b]+(missing[a] if a < n else 0))
                point = np.r_[missing,worst[:n]]
                admitted = np.all(point <= upper) and np.all(A @ point <= rhs)
                _,actual = bounds(h.pairs,bytearray(1-int(x) for x in missing))
                require(bool(admitted) == (max(actual) <= 1), 'integer native one-join model is not exact')
            reported,witness = calculate(h)
            require(witness is not None and verify_certificate(h,witness)['lower'] == reported['lower'] <= global_best,
                    'incorrect exact arithmetic one-join dual')
    print('All 360 priority and six fractional schedules agree with exhaustive local and global caches.')


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',nargs='?',choices=CASES)
    cli.add_argument('--budget',type=int,default=1)
    cli.add_argument('--groups',type=int,default=4)
    cli.add_argument('--rounds',type=int,default=5)
    args = cli.parse_args()
    if args.case is None:
        run()
    else:
        source = LARGE if args.case == 'go' else OLD/CASES[args.case]/'dated'
        result = refine(NativePlan(source),args.budget,groups=args.groups,rounds=args.rounds)
        path = Path('tmp/bounded-native-parent-2026-11-24')/args.case/f'{args.budget}-interval.json'
        save_report(path,result)
