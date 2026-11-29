"""Compare every selectable POST request and the real old VIndex producer to the integrated cost."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from fractions import Fraction
from functools import lru_cache
from pathlib import Path
from random import Random
from shutil import copyfile
from tempfile import TemporaryDirectory

from all_key_posting_windows import all_posting
from backward_radix_store import write_source_files
from bench_backward_radix_store import Native
from ct_cold_disclosure import TreeHash
from native_point_cache_gain import native_graph
from native_selectable_posting import (PostingPlan, native_map_post_roots, registered_map_rates,
                                      selectable_jobs, target_posting_monotone, target_posting_rates)
from rank_page_cover import split_size
from vindex_dated_plan import NativePlan
from vindex_dated_storage import write_common, write_map
from vindex_external_audit import ExternalAudit, U64, indexed_window, verify_lookup
from vindex_history import verify_positions
from vindex_lifetime_cache import write_cache


def stock_requests(plan, profiles, key_weights):
    tally = [0] * len(plan.children)
    queries = 0
    for e, lo, hi, latest, rate in profiles:
        for slot, seq in enumerate(plan.positions, 1):
            count = bisect_left(seq, plan.dates[e])
            if not count:
                continue
            direct = set()

            def request(start, width):
                direct.add(plan.node(slot - 1, start, width))
                return bytes(32)

            request(0, count)
            indexed_window(count, lo, hi, latest, lambda p: bisect_left(seq, p, 0, count), seq.__getitem__,
                           lambda a, b: tuple(seq[a:b]), request)
            weight = 1 if key_weights is None else key_weights[plan.keys[slot - 1]]
            for node in direct:
                tally[node] += rate * weight
            queries += 1
    return tally, queries


def rectangle_checks():
    rng = Random(522611)
    queries = trials = 0
    empty = PostingPlan((), {})
    assert target_posting_rates(empty, ()) == []
    assert PostingPlan([1], {b'future': [], b'active': [0]}).keys == (b'active',)
    assert PostingPlan([2], {b'never': []}, key_order=[]).keys == ()
    graph, offsets = selectable_jobs([], [], empty, [], [], [], [])
    assert graph.cost({offsets.dummy}) == 0
    for n in range(1, 38):
        dates = sorted({n, *rng.sample(range(1, n + 1), min(n, 6))})
        posts = defaultdict(list)
        for i in range(n):
            for k in rng.sample(range(7), rng.randrange(5)):
                posts[k].append(i)
        plan = PostingPlan(dates, posts)
        for u in range(len(plan.children)):
            slot, start, size = plan.label(u)
            assert plan.node(slot - 1, start, size) == u
        profiles = []
        for e, stop in enumerate(dates):
            windows = ([(a, b) for a in range(stop + 1) for b in range(a, stop + 1)] if n <= 9 else
                       [(0, stop), (stop, stop), *[sorted(rng.choices(range(stop + 1), k=2)) for _ in range(4)]])
            for a, b in windows:
                for latest in (False, True):
                    profiles.append((e, a, b, latest, rng.randrange(4)))
        rng.shuffle(profiles)
        for weights in (None, {k: Fraction(k % 4, k + 2) for k in posts}):
            base = target_posting_rates(plan, profiles, key_weights=weights)
            wanted, total = stock_requests(plan, profiles, weights)
            assert base == wanted
            trials += 1
            queries += total
            if weights is None:
                jobs, at = selectable_jobs([], [], plan, base, [], [], [])
                separated = [[row for row in profiles if row[3] == last] for last in (False, True)]
                for grain in (1, 2, 8):
                    known, _ = all_posting(dates, posts, separated, grain)
                    assert jobs.cost(plan.original_grain(grain) | {at.dummy}) == known
    return trials, queries


def rectangle_reduction():
    """A single non-perfect child per 16-occurrence name realizes an arbitrary planar box."""
    rng = Random(51097)
    m = 33
    boxes = []
    for _ in range(74):
        x0, x1 = sorted(rng.sample(range(m), 2))
        y0, y1 = sorted(rng.sample(range(m), 2))
        boxes.append((x0, x1, y0, y1))
    points = [(rng.randrange(m), rng.randrange(m), Fraction(rng.randrange(8), rng.randrange(1, 7)))
              for _ in range(93)]

    def raw_x(x):
        return 16 * (m + x + 2)

    def raw_y(y):
        return 16 * (1 + y)

    posts = {}
    dates = {raw_x(x) for x, _, _ in points}
    dates.add(raw_x(m))
    for k, (x0, x1, y0, y1) in enumerate(boxes):
        a, b, c, d = raw_y(y0), raw_y(y1), raw_x(x0), raw_x(x1)
        posts[k] = [*range(7), a, a + 1, a + 2, a + 3, b, b + 1, b + 2, c, d]
        dates.add(c + 1)
    dates = sorted(dates)
    plan = PostingPlan(dates, posts)
    schedule = [(bisect_left(dates, raw_x(x)), 0, raw_y(y), bool(i % 2), w)
                for i, (x, y, w) in enumerate(points)]
    rates = target_posting_rates(plan, schedule)
    for k, (x0, x1, y0, y1) in enumerate(boxes):
        expected = sum(w for x, y, w in points if x0 < x <= x1 and y0 < y <= y1)
        assert rates[plan.node(k, 12, 3)] == expected
    stock, _ = stock_requests(plan, schedule, None)
    assert rates == stock
    return len(boxes), len(points)


def monotone_checks():
    rng = Random(73399)
    tested = 0
    for n in range(7, 65, 3):
        dates = sorted({n, *rng.sample(range(1, n + 1), min(n, 8))})
        posts = defaultdict(list)
        for p in range(n):
            for k in rng.sample(range(5), rng.randrange(5)):
                posts[k].append(p)
        plan = PostingPlan(dates, posts)
        weights = {k: Fraction(k + 1, k + 3) for k in posts}
        families = []
        late = [e for e, stop in enumerate(dates) if stop >= n // 2]
        for orientation in range(8):
            es = sorted(rng.choices(late, k=17), reverse=bool(orientation & 1))
            ls = sorted(rng.choices(range(n // 4 + 1), k=17), reverse=bool(orientation & 2))
            us = sorted(rng.choices(range(n // 4, n // 2 + 1), k=17), reverse=bool(orientation & 4))
            for last in (True, False):
                fam = [(e, a, b, last, rng.randrange(5)) for e, a, b in zip(es, ls, us, strict=True)]
                families.append(fam)
                assert target_posting_monotone(plan, [fam], key_weights=weights) == stock_requests(plan, fam, weights)[0]
                tested += 1
        assert (target_posting_monotone(plan, families, key_weights=weights) ==
                target_posting_rates(plan, [r for f in families for r in f], key_weights=weights))
    return tested


def complete_checks():
    rng = Random(566012)
    dates = [1, 4, 7, 12, 21, 31]
    rows = [f'raw-{p % 4}'.encode() for p in range(dates[-1])]
    # The first issued map is empty; several later names hit the same ordinal.
    posts = {b'a': [2, 3, 4, 6, 8, 9, 10, 12, 13, 18, 24, 25, 29, 30], b'b': [6, 9, 13, 20, 29],
             b'c': [1, 13, 18, 24, 25, 30], b'd': [9], b'e': [17, 19, 30]}
    names = sorted(posts)
    plan = PostingPlan(dates, posts, key_order=names)
    profiles = []
    for e, n in enumerate(dates):
        for a, b in ((0, n), (0, 0), (n, n), (n // 3, n - n // 3), (n // 2, n // 2)):
            for last in (False, True):
                profiles.append((e, a, b, last, 1 + e % 3))
    rng.shuffle(profiles)
    queries = overlapping = 0

    with TemporaryDirectory() as work:
        source, archive = Path(work) / 'source', Path(work) / 'lifetime-selectable'
        external = ExternalAudit(source)
        try:
            genuine = sorted((key, bisect_right(dates, p) + 1, p) for key, seq in posts.items() for p in seq)
            external.build(genuine, len(dates))
        finally:
            external.close()
        mplan = NativePlan(source)
        edges, roots, _, ids = native_graph(mplan)
        leaf_post = native_map_post_roots(plan, mplan, ids)
        weights = {key: i + 1 for i, key in enumerate(names)}
        post_base = target_posting_rates(plan, profiles, key_weights=weights)
        map_base = registered_map_rates(edges, roots[1:], leaf_post, plan, profiles, key_weights=weights)
        graph, at = selectable_jobs([], [], plan, post_base, edges, map_base, leaf_post)

        archive.mkdir()
        write_source_files(archive, rows, [[], *(posts[k] for k in names)], [dates], grain=4, raw_grain=4)
        copyfile(source / 'keys', archive / 'keys')
        write_common(mplan, archive / 'common')
        write_map(mplan, archive / 'rank-derived', 'rank', leaf_hashes=False, proper_hashes=False)

        digest = []
        for v, pair in enumerate(plan.children):
            slot, start, size = plan.label(v)
            value = (TreeHash.join(*(digest[c] for c in pair)) if size > 1 else
                     TreeHash.leaf(U64.pack(posts[names[slot - 1]][start])))
            digest.append(value)

        trials = [(set(), set()), (plan.original_grain(4), set()), (set(range(len(digest))), set(range(len(ids))))]
        for divisor in (3, 5, 9):
            trials.append(({u for u in range(len(digest)) if rng.randrange(divisor) == 0},
                           {v for v in range(len(ids)) if rng.randrange(divisor) == 0}))
        for saved_post, saved_map in trials:
            write_cache(mplan, archive / 'cache', {ids[v] for v in saved_map}, [], [])
            actual = 0
            with Native(archive) as db:
                def rebuild(slot, first, size):
                    v = plan.node(slot - 1, first, size)
                    if v in saved_post:
                        return digest[v]
                    calls[v] += 1
                    if size == 1:
                        return TreeHash.leaf(U64.pack(posts[names[slot - 1]][first]))
                    left = split_size(size)
                    return TreeHash.join(rebuild(slot, first, left), rebuild(slot, first + left, size - left))

                db.common.post_root = lru_cache(maxsize=256)(rebuild)
                for e, lo, hi, last, rate in profiles:
                    n = dates[e]
                    for k, key in enumerate(names):
                        seq = posts[key]
                        if seq[0] >= n:
                            continue
                        calls = Counter()
                        db.common.begin_query()
                        db.index.reset()
                        value, proof, ticket = db.index.lookup(e + 1, key)
                        page = db.common.page_from_ticket(ticket, lo, hi, last)
                        verify_lookup(mplan.roots[e + 1], key, value, proof)
                        result = verify_positions(value, 0, n, lo, hi, last, page)
                        expected = seq[bisect_left(seq, lo):bisect_left(seq, hi)]
                        assert list(result) == (expected[-1:] if last else expected)
                        actual += (db.index.hash_calls + sum(calls.values())) * rate * weights[key]
                        overlapping += any(c > 1 for c in calls.values())
                        queries += 1
            selected = saved_post | {at.map_offset + v for v in saved_map} | {at.dummy}
            assert actual == graph.cost(selected), (actual, graph.cost(selected))
    assert overlapping > 0, 'no original subtree was rebuilt twice across independent top-level requests'
    return len(trials), queries, overlapping


if __name__ == '__main__':
    print('top-level operand checks', *rectangle_checks())
    print('individual native POST outputs realizing weighted rectangles', *rectangle_reduction())
    print('monotone schedules in both orientations', monotone_checks())
    print('physical map and posting checks', *complete_checks())
