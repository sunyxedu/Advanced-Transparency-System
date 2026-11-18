"""Check sparse and crowded versions, bitmap neighbors and queries during later writes."""

from bisect import bisect_right
import json
from random import Random

from check_rank_page_batches import rejects
from online_cut_locator import KeyVersions, OnlineCuts


def all_bitmaps():
    p = OnlineCuts(6, 8, 77)
    queries = 0
    for mask in range(1, 256):
        values = KeyVersions(p)
        versions = [v for v in range(8) if mask & (1 << v)]
        for v in versions:
            values.write(v, 10*v)
            values.write(v, 10*v+1)
        for v in range(8):
            expected = max((10*i+1 for i in versions if i <= v), default=None)
            assert values.find(v) == expected
            queries += 1
    return queries


def case(width, limit, collide):
    p = OnlineCuts(width, limit, 92, collide)
    rng, truth = Random(limit), {}
    records, queries = 0, 0
    rejects(lambda: p.latest(0, 0))
    cuts = sorted({0, limit-1, *[rng.randrange(limit) for _ in range(200)]})
    for version in cuts:
        while p.published < version:
            p.publish()
        for j in range(2 if version%3 else 3):
            keys = (0, version%17, 1+rng.randrange(60), 0) if j else (version%31,)
            raw = records.to_bytes(3, 'big')
            p.append(keys, raw)
            for key in set(keys):
                truth.setdefault(key, []).append((version, records, raw))
            records += 1
            if version:
                for key in keys:
                    old = rng.randrange(version)
                    expected = [x for x in truth[key] if x[0] <= old]
                    assert p.latest(key, old) == (expected[-1][1:] if expected else None)
                    queries += 1
        assert p.publish() == version
    for cut in list(cuts)+[rng.randrange(limit) for _ in range(100)]:
        for key in range(64):
            history = truth.get(key, [])
            index = bisect_right([x[0] for x in history], cut)
            assert p.latest(key, cut) == (history[index-1][1:] if index else None)
            queries += 1
    rejects(p.publish)
    rejects(lambda: p.append((), b''))
    distinct_versions = sum(len({x[0] for x in seq}) for seq in truth.values())
    vectors = [e.value for e in p.keys.entries()]
    prefixes = sum(v.directory.count for v in vectors if v.directory is not None)
    assert distinct_versions == sum(len(v.rows) for v in vectors)
    representatives = sum((len(v.rows)-1)//p.depth for v in vectors)
    assert prefixes <= (p.depth+1)*representatives and representatives*p.depth <= distinct_versions
    return dict(address_bits=width, max_cuts=limit, digits=p.depth, keys=len(vectors), records=records,
                visible_updates=distinct_versions, representatives=representatives, prefixes=prefixes,
                checked_queries=queries, forced_collisions=collide)


def wide():
    p = OnlineCuts(54, (1 << 53)+19, 77)
    rng, versions = Random(31), set(range(100))
    for _ in range(1000):
        versions.add(rng.randrange(p.max_cuts))
    values = KeyVersions(p)
    times = sorted(versions)
    for i, time in enumerate(times):
        values.write(time, i)
    max_probes = 0
    for q in times+[rng.randrange(p.max_cuts) for _ in range(5000)]:
        before = values.directory.hash_calls
        assert values.find(q) == bisect_right(times, q)-1
        probes = values.directory.hash_calls-before
        assert probes <= p.depth.bit_length()+2
        max_probes = max(max_probes, probes)
    return dict(digits=p.depth, times=len(times), queries=5000+len(times), max_prefix_lookups=max_probes)


if __name__ == '__main__':
    cases = [case(12, e, c) for e in (4, 32, 128, 1027) for c in (False, True)]
    print(json.dumps(dict(exhaustive=all_bitmaps(), cases=cases, wide=wide(), timing_run=False), indent=2))
