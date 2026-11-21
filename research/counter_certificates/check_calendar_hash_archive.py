"""Verify all issued old native roots for mixed publication sizes and repeated slot writes."""

from copy import copy
from hashlib import sha256
import json
from random import Random

from calendar_hash_archive import Page, check_point
import calendar_hash_micro as micro
from check_causal_graph_log import reject
from historical_point_vector import Pin, PreparedPage, Suite


def tag(i):
    return Pin(0, sha256(i.to_bytes(8, 'big')).digest())


def run():
    rng = Random(41)
    counts = []
    points = 0
    for radix in (2, 8, 32, 128):
        s = Suite(b'published hash root calendar', radix, 1)
        initial = [tag(d) for d in range(radix)]
        page = Page(s, 1, 0, initial)
        oracle = PreparedPage(s, 1, initial.copy())
        states = [(Pin(0, oracle.root), tuple(oracle.cells))]
        for it in range(36):
            n = (1, 1, radix//2, radix, 2, radix+4)[it%6]
            writes = [(rng.randrange(radix), tag(1000+j+it*(radix+4))) for j in range(n)]
            for d, v in writes:
                label = s.label(1, d, v)
                r = s.local_root(d, label, oracle.opening(d))
                oracle.replace(d, v, label, r)
            pin = page.publish(writes)
            assert pin == Pin(states[-1][0].version+len(writes), oracle.root)
            states.append((pin, tuple(oracle.cells)))
        archived = hot = 0
        for pin, values in states:
            for d, expected in enumerate(values):
                child, path, data = page.open(pin, d)
                assert child == expected
                if data is None:
                    assert s.local_root(d, s.label(1, d, child), path) == pin.root
                    hot += 1
                else:
                    assert check_point(data.domain, radix, 1, data.head, pin, d, path) == expected
                    archived += 1
        assert hot and archived
        points += archived+hot
        skipped = next((Pin(a.version+1, b.root) for (a, _), (b, _) in zip(states, states[1:])
                        if b.version > a.version+1), None)
        reject(lambda: page.open(skipped, 0))
        pins = {a.version for a, _ in states}
        assert all(c.last in pins for t in page.tables for c in t.columns)
        counts.append(dict(radix=radix, closures=page.closures, archived_lookups=archived,
                           hot_lookups=hot, stored_windows=len(page.tables)))

    s = Suite(b'separate calibration for sparse and dense cuts', 16, 1)
    capture = micro.Capture(s, 1, [tag(i) for i in range(16)])
    publications = [capture.publish([(i, tag(30+i)) for i in range(13)]),
                    capture.publish([(1, tag(65)), (1, tag(64))]), capture.publish([(15, tag(70))])]
    m = micro.make(s.context, 16, publications)
    assert micro.verify(s, 1, m) == (capture.clock, capture.tree.nodes[1])
    incomplete = copy(m)
    incomplete.groups = dict(m.groups)
    del incomplete.groups[0]
    reject(lambda: micro.verify(s, 1, incomplete))
    same = copy(m)
    same.groups = dict(m.groups)
    same.groups[0] = [m.groups[0][0], m.groups[0][0]]
    reject(lambda: micro.verify(s, 1, same))
    row = list(m.groups[0][0])
    row[5] = [0]
    mismatch = copy(m)
    mismatch.groups = dict(m.groups)
    mismatch.groups[0] = [row, m.groups[0][1]]
    reject(lambda: micro.verify(s, 1, mismatch))
    return dict(published_points=points, examples=counts, omitted_and_repeated_columns_rejected=True)


if __name__ == '__main__':
    print(json.dumps(run()))
