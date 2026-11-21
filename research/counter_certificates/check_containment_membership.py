"""Check all small interval incidences and compare cryptographic chains to real live factors."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_historical_point_vector import reject
from check_static_rsa_vector import read
import containment_membership as cells
from interval_containment_paths import route
from lifetime_quotients import Life, Profile, product
from temporal_membership import Point


def routing():
    checked = longest = 0
    rng = Random(29082)

    def test(w, a, b, i):
        nonlocal checked, longest
        path = route(w, a, b, i)
        assert path[0] == (a, b) and path[-1] == (i, i+1) and len(path) <= 5
        assert all(l <= x < y <= r and (l, r) != (x, y) for (l, r), (x, y) in zip(path, path[1:]))
        checked += 1
        longest = max(longest, len(path)-1)

    for w in (1, 2, 4, 8, 16, 32, 64, 128):
        for a in range(w):
            for b in range(a+1, w+1):
                for t in range(a, b):
                    test(w, a, b, t)
    for h in (8, 9, 10, 13, 20, 32, 80, 155):
        w = 1 << h
        for _ in range(1000):
            a = rng.randrange(w)
            b = rng.randrange(a+1, w+1)
            test(w, a, b, rng.choice((a, b-1, rng.randrange(a, b))))
    assert longest == 4
    return checked, longest


def check(group):
    p = Profile(group, b'interval graph', representative_bits=64, challenge_bits=64)
    times = (0, 1, 3, 4, 6, 11, 13, 17, 19, 20, 23, 25, 40)
    spans = ((0, None), (0, 0), (1, 25), (3, 20), (3, 19), (4, 23), (4, 11), (17, 25), (18, 23), (0, 19))
    rows = [Life(a, b, p.representative(bytes([j]))) for j, (a, b) in enumerate(spans)]
    scope = sha256(b'one page').digest()
    points = [Point(t, scope, group.wire(pow(group.base, product(x.factor for x in rows if x.born <= t
                      and (x.spent is None or t < x.spent)), group.modulus))) for t in times]
    cache = cells.Archive(p, points, rows)
    count = 0
    for t, point in enumerate(points):
        for j, row in enumerate(rows):
            if row.born > point.time or row.spent is not None and point.time >= row.spent:
                reject(lambda: cache.opening(t, j))
                continue
            cells.verify(p, point, row.factor, cache.opening(t, j))
            count += 1
    opening = cache.opening(5, 0)
    assert opening[3]
    bad = opening[:3] + [opening[3] * 5]
    reject(lambda: cells.verify(p, points[5], rows[0].factor, bad))
    reject(lambda: cells.verify(p, points[5], rows[1].factor, opening))
    return dict(memberships=count, bridges=len(cache.edge_keys), token_starts=sum(v is not None for v in cache.starts))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    summary = check(read(args.parameters))
    summary['routing_checks'], summary['max_bridges'] = routing()
    print(json.dumps(summary))
