"""Check all future-unselected row/cut openings against independent integer exponents."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_static_rsa_vector import read
from lifetime_quotients import Life, Profile, cover, product
from temporal_membership import Archive, Point, TAG, bridge_prime, containing_node, verify


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError('invalid data accepted')


def check(group):
    p = Profile(group, b'temporal membership arithmetic', representative_bits=64, challenge_bits=64)
    times = [0, 1, 3, 4, 8, 10, 12, 14, 18, 20, 25, 30, 39]
    rng = Random(6701)
    intervals = [(0, None), (0, 0), (3, 3), (0, 2), (1, 30), (40, None)]
    for i in range(22):
        born = rng.randrange(10)
        intervals.append((born, rng.randrange(born, 42) if i % 3 else None))
    lives = [Life(a, b, p.representative(b'row' + bytes([i]))) for i, (a, b) in enumerate(intervals)]
    live = [[i for i, row in enumerate(lives) if row.born <= t and (row.spent is None or t < row.spent)]
            for t in times]
    amounts = [product(lives[i].factor for i in ids) for ids in live]
    points = [Point(t, sha256(bytes([t])).digest(), group.wire(pow(group.base, total, group.modulus)))
              for t, total in zip(times, amounts, strict=True)]
    store = Archive(p, points, lives)
    by_node = {}
    for i, (first, stop) in enumerate(store.ranges):
        for node in cover(store.width, first, stop):
            by_node.setdefault(node, []).append(i)
    accepted = 0
    for t, point in enumerate(points):
        for i, life in enumerate(lives):
            if i not in live[t]:
                reject(lambda: store.opening(t, i))
                continue
            proof = store.opening(t, i)
            verify(p, point, life.factor, proof)
            v, _ = containing_node(store.width, *store.ranges[i], t)
            cohort = product(lives[j].factor for j in by_node[v])
            k = amounts[t] // cohort
            a = group.wire(pow(group.base, cohort, group.modulus))
            b = group.wire(pow(group.base, k, group.modulus))
            prime = bridge_prime(p, point, a, b)
            q, r = divmod(k, prime)
            direct = [TAG, a, b, group.wire(pow(group.base, q, group.modulus)),
                      group.wire(pow(group.unit(a), q, group.modulus)), r.to_bytes(8, 'big'),
                      group.wire(pow(group.base, cohort // life.factor, group.modulus))]
            assert direct == proof
            accepted += 1
    # Use a bridge with a nonzero quotient to exercise both independent checks.
    cut, ordinal = next((t, i) for t, ids in enumerate(live) for i in ids
                        if store.opening(t, i)[3] != group.wire(1))
    valid = store.opening(cut, ordinal)
    for index in range(7):
        changed = valid.copy()
        if index == 0:
            changed[index] = b'wrong format'
        elif index == 5:
            changed[index] = bytes([255]) * 8
        else:
            changed[index] = group.wire(group.unit(changed[index]) * group.base)
        reject(lambda: verify(p, points[cut], lives[ordinal].factor, changed))
    reject(lambda: verify(p, replace(points[cut], scope=bytes(32)), lives[ordinal].factor, valid))
    reject(lambda: verify(p, points[cut], lives[1].factor, valid))
    reject(lambda: Archive(p, [replace(points[0], root=group.wire(1))], lives))
    reject(lambda: Archive(p, points, [*lives, lives[0]]))
    assert not Archive(p, [Point(0, bytes(32), group.wire(group.base))], []).attachments
    checks = 0
    for width in (1, 2, 4, 8, 16, 32):
        for start in range(width):
            for stop in range(start + 1, width + 1):
                opts = set(cover(width, start, stop))
                slots = Counter((v.bit_length(), v % 2) for v in opts)
                assert max(slots.values()) == 1
                for at in range(start, stop):
                    node, height = containing_node(width, start, stop, at)
                    assert node in opts and node == (width + at) >> height
                    checks += 1
    return dict(rows=len(lives), cuts=len(times), accepted_memberships=accepted,
                canonical_node_checks=checks, stored_static_memberships=store.attachments,
                stored_bridges=sum(v is not None for layer in store.bridges for v in layer),
                path_exponent_bits=store.path_exponent_bits, setup=group.identity.hex())


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('parameters', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(read(args.parameters))))
