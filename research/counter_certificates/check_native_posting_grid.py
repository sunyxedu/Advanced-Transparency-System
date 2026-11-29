"""Exercise both sides of the coordinate-grid limit with original indexed_window outputs."""

from collections import defaultdict
from fractions import Fraction
from random import Random

from check_selectable_posting import stock_requests
from native_posting_grid import target_posting_grid
from native_selectable_posting import PostingPlan, target_posting_rates


def check():
    rng = Random(556733)
    cases = proofs = 0
    for n in range(4, 64, 2):
        dates = sorted({n // 2, n // 2 + 1, n})
        posts = defaultdict(list)
        for i in range(n):
            for k in rng.sample(range(8), rng.randrange(5)):
                posts[k].append(i)
        plan = PostingPlan(dates, posts)
        ends = sorted({0, n // 4, n // 2})
        weights = {k: Fraction(k + 1, k + 3) for k in posts}
        for common in (True, False):
            for scale in (None, weights):
                rows = []
                for _ in range(35):
                    lo, hi = sorted(rng.choices(ends, k=2))
                    rows.append((rng.randrange(len(dates)), lo, hi, common or bool(rng.randrange(2)), rng.randrange(4)))
                grid, meta = target_posting_grid(plan, rows, key_weights=scale)
                expected, count = stock_requests(plan, rows, scale)
                assert grid == expected == target_posting_rates(plan, rows, key_weights=scale)
                assert meta['cells'] <= meta['limit'] and (not common or meta['common'])
                cases += 1
                proofs += count
    dates = list(range(1, 129))
    plan = PostingPlan(dates, {b'a': [0, 12, 48]})
    rows = [(e, e // 3, n, False, 1) for e, n in enumerate(dates)]
    declined, meta = target_posting_grid(plan, rows)
    assert declined is None and meta['cells'] > meta['limit']
    assert target_posting_grid(plan, [])[0] == [0] * len(plan.children)
    print(cases, 'admitted integral grids;', proofs, 'explicit stock windows; oversized coordinate grid declined')


if __name__ == '__main__':
    check()
