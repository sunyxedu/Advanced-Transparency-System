"""Check every chronological gap against ordinary ordered insertion."""

from bisect import bisect_left
from itertools import product
import json
from random import Random

from epoch_gap_locator import EpochLocator, Hint, radix_order


def oracle(sequence, ordered, slots):
    result = []
    for key in sequence:
        if key in slots:
            result.append(Hint(slots[key], False))
            continue
        i = bisect_left(ordered, key)
        pred = slots[ordered[i-1]] if i else None
        succ = slots[ordered[i]] if i < len(ordered) else None
        slot = len(slots)+1
        result.append(Hint(slot, True, pred, succ))
        slots[key] = slot
        ordered.insert(i, key)
    return result


def check(batches, block_size):
    locator = EpochLocator(256, block_size, 5)
    ordered, slots = [], {}
    for batch in batches:
        assert radix_order(batch, 256, 5) == sorted(range(len(batch)), key=batch.__getitem__)
        assert locator.prepare(batch) == oracle(batch, ordered, slots)
        assert [pair for b in locator.buckets for pair in b.ordered()] == [(k, slots[k]) for k in ordered]
    return locator


if __name__ == '__main__':
    cases = 0
    for batch in product((0, 1, 3), repeat=4):
        for cut in range(5):
            check([batch[:cut], batch[cut:]], 3)
            cases += 1
    rng = Random(30803)
    keys = [rng.getrandbits(256) for _ in range(400)]
    runs = [keys[:80], list(reversed(keys[80:180])), keys[180:320], [], [0, 2**256-1]*8]
    runs.extend([[keys[rng.randrange(400)] for _ in range(40)] for _ in range(12)])
    last = check(runs, 17)
    assert len(last.buckets) > 1 and last.rebuilt_keys and last.local_queries
    print(json.dumps(dict(exhaustive=cases, raw_ordered_events=sum(map(len, runs)),
                          buckets=len(last.buckets), old_key_queries=last.local_queries,
                          directory_entries=last.directory_visits, repartitioned_keys=last.rebuilt_keys)))
