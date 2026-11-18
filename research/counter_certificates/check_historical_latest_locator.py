"""Compare the locator with literal histories as the same archive keeps growing."""

import json
from random import Random

from historical_latest_locator import HistoricalLocator


def check(collide):
    width, rng = 10, Random(44)
    server = HistoricalLocator(width, 729, collide)
    truth, checks = {}, 0
    assert server.latest(0, 0) is None
    for i in range(1 << width):
        keys = () if i%7 == 0 else (i, 7, i%29, 7)
        raw = i.to_bytes(2, 'little') if i%9 else b''
        server.append(keys, raw)
        for key in set(keys):
            truth.setdefault(key, []).append((i, raw))
        if i%37 == 0 or i+1 == 1 << width:
            for key in (i, 7, i%29, rng.randrange(1 << width)):
                for stop in (0, 1, i//2, i+1):
                    expected = [pair for pair in truth.get(key, ()) if pair[0] < stop]
                    assert server.latest(key, stop) == (expected[-1] if expected else None)
                    low = stop//4
                    assert server.history(key, low, stop) == [v for v in expected if low <= v[0]]
                    checks += 2
    postings = [entry.value for entry in server.keys.entries()]
    total = sum(p.size for p in postings)
    reps = sum(p.representatives for p in postings)
    assert reps <= total//width
    assert all(p.directory is None for p in postings if p.size <= width)
    return dict(forced_collisions=collide, queries=checks, records=len(server.records), keys=len(postings),
                occurrences=total, representatives=reps)


if __name__ == '__main__':
    print(json.dumps(dict(cases=[check(False), check(True)], timing_run=False), indent=2))
