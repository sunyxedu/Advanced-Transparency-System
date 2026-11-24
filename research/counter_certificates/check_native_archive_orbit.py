"""Exhaustively verify the fixed native multiproof orbit and independently replay its coded lower-bound demands."""

from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations

from native_archive_orbit import boundaries, bottom_levels, coded_lower, diagonal, harvest_depth, hits, level_batches, realize, weights, worst


def direct_height(t, lo, width, selected, cache):
    if not any(lo <= x < lo + width for x in selected):
        def build(j, s):
            if j == 0 or (j, s) in cache:
                return 0
            return 1 + build(j - 1, 2 * s) + build(j - 1, 2 * s + 1)
        return build(t, lo // width)
    if t == 0:
        return 0
    half = width // 2
    return direct_height(t-1, lo, half, selected, cache) + direct_height(t-1, lo+half, half, selected, cache)


def check_orbits():
    h = 3
    d = 1 << h
    places = [(j, i) for j in range(1, h) for i in range(d >> j)]
    sets = [xs for k in range(1, d + 1) for xs in combinations(range(d), k)]
    histograms = {xs: hits(h, xs) for xs in sets}
    for bitmap in range(1 << len(places)):
        cache = {v for i, v in enumerate(places) if bitmap >> i & 1}
        path_weights = []
        for x in range(d):
            levels = [j for j in range(1, h) if (j, x >> j) in cache]
            path_weights.append(weights(h, levels))
        coeff = [sum(a) for a in zip(*path_weights, strict=True)]
        totals = defaultdict(int)
        counts = Counter()
        for xs in sets:
            profile = histograms[xs]
            totals[profile] += direct_height(h, 0, d, xs, cache)
            counts[profile] += 1
        for profile, total in totals.items():
            assert total * d == counts[profile] * sum(a*b for a, b in zip(coeff, profile, strict=True))
        for k in range(1, d+1):
            for exact in (False, True):
                value, case = worst(coeff, k, exact=exact)
                assert value == max(sum(a*b for a, b in zip(coeff, pr, strict=True)) for pr in counts
                                    if pr[0] == k or not exact and pr[0] <= k)
                assert hits(h, realize(case)) == case
    return (1 << len(places)) * len(sets)


def digest(data):
    return sha256(data).digest()


def replay(h, batch):
    size = 1 << h
    # Independent recursive bit reversal by even/odd shuffles.
    order = [0]
    for _ in range(h):
        order = [2*x for x in order] + [2*x+1 for x in order]
    current = {(0, i): (digest(b'I' + bytes([i])), -1) for i in range(size)}
    for j in range(1, h+1):
        for i in range(size >> j):
            current[j, i] = (digest(b'J' + current[j-1,2*i][0] + current[j-1,2*i+1][0]), -1)
    snapshots = {}
    for t in range(3 * size):
        p = order[t % size]
        current[0, p] = (digest(b'L' + t.to_bytes(4, 'big')), t)
        for j in range(1, h+1):
            p >>= 1
            current[j, p] = (digest(b'J' + current[j-1,2*p][0] + current[j-1,2*p+1][0]), t)
        if (t+1) % batch == 0:
            snapshots[t] = dict(current)
    return snapshots


def verify_frontier(h, chosen, snapshot):
    supplied = {(0, x): snapshot[0, x][0] for x in chosen}
    sides = dict((index, snapshot[index][0]) for index in boundaries(h, chosen))
    supplied.update(sides)
    def rebuild(j, i):
        if (j, i) in supplied:
            return supplied[j, i]
        return digest(b'J' + rebuild(j-1, 2*i) + rebuild(j-1, 2*i+1))
    assert rebuild(h,0) == snapshot[h,0][0]
    return sides


def check_disclosures():
    schedules = words = frontier_sets = level_targets = 0
    for h in (4, 5, 6, 7):
        d = 1 << h
        for batch in (1,2,4,8):
            epochs = 2 * d // batch
            archive = replay(h,batch)
            for k in sorted({1, 2, 3, 6, d//2, d-3, d}):
                for w in range(k.bit_length()):
                    width = 1 << w
                    distinct = set()
                    for t, chosen, expected in diagonal(h, batch, k, epochs, width=width):
                        assert len(set(chosen)) == k and max(chosen) < d
                        sides = verify_frontier(h, chosen, archive[t])
                        for j, i, birth in expected:
                            key, since = archive[t][j, i]
                            assert sides[j, i] == key and since == birth and key not in distinct
                            distinct.add(key)
                    assert len(distinct) == batch * epochs * harvest_depth(h, batch, k, width)
                    words += len(distinct)
                    schedules += 1
    for h in range(2,7):
        d = 1<<h
        for k in range(1,d):
            for j in range(1,h):
                s = 1<<j
                if d-k < s:
                    continue
                seen = set()
                bundles = list(level_batches(h,j,k))
                r = min(k,(d-k)//s,(d//s)//2)
                assert len(bundles)*r <= 2*(d//s)
                for blocks, chosen in bundles:
                    assert len(chosen) == k and set((j,i) for i in blocks) <= set(boundaries(h, chosen))
                    seen.update(blocks)
                    frontier_sets += 1
                assert len(seen) == d//s
                level_targets += len(seen)
    return schedules, words, frontier_sets, level_targets


def check_dense():
    total = 0
    for h in range(1,9):
        d = 1<<h
        for k in range(1,d+1):
            missing = d-k
            worst_no_cache, _ = worst(weights(h, ()), k, exact=True)
            assert worst_no_cache == missing - missing.bit_count()
            for budget in {0,1,2,4,7,15,missing//3,missing}:
                chosen = bottom_levels(d,k,budget)
                mx, _ = worst(weights(h, chosen), k, exact=True)
                assert mx <= budget
                total += 1
    # A proof budget of 256 general-purpose oracle calls for 256 real leaves.
    size = 1 << 30
    rate, width, depth = coded_lower(30, 1, 256, 256, size)
    assert (rate // size, width, depth) == (20, 256, 21)
    assert len(bottom_levels(size, 256, 256)) == 22
    return total


if __name__ == '__main__':
    a = check_orbits()
    b, c, e, f = check_disclosures()
    print(dict(arbitrary_cache_query_pairs=a, verified_diagonal_schedules=b, distinct_issued_diagonal_hashes=c,
               exact_transaction_cover_batches=e, covered_entropic_node_positions=f, checked_worst_budgets=check_dense()))
