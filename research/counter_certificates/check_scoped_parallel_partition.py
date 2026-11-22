"""Compare replay cuts to exhaustive schedules priced from actual group-entry versions."""

import json
from random import Random

from check_scoped_page_contract import h, reject
from scoped_parallel_partition import lifetimes, partition, raw_version_keys


def prices(rows, cuts, size):
    incoming = set(v for group in raw_version_keys(rows, cuts) for v in group if v[1])
    return size * len(incoming)


def run():
    rng = Random(119)
    trials = scheduled = 0
    for k in range(9):
        for _ in range(11):
            rows, values = [], {}
            for i in range(k):
                row = []
                for p in range(5):
                    if rng.randrange(3):
                        before = values.get(p, h(0))
                        after = before if rng.randrange(3) else h((i, p, rng.randrange(2)))
                        values[p] = after
                        row.append((p, before, after))
                rows.append(row)
            cycles = [rng.randrange(1, 9) for _ in rows]
            cap = max(cycles, default=0) + rng.randrange(8)
            pages = max(map(len, rows), default=0) + rng.randrange(2)
            fee, size = rng.randrange(4), rng.randrange(1, 8)
            valid = []
            spans, _, _ = lifetimes(rows)
            for mask in range(1 << max(0, k-1)):
                cuts = tuple([i+1 for i in range(k-1) if mask >> i & 1] + ([k] if k else []))
                cost = prices(rows, cuts, size)
                assert cost == size * sum(any(a <= y < b for y in cuts) for a, b in spans)
                if all(sum(cycles[x:y]) <= cap and len({v[0] for row in rows[x:y] for v in row}) <= pages
                       for x, y in zip((0, *cuts), cuts)):
                    valid.append((cost+fee*len(cuts), len(cuts)))
                scheduled += 1
            for p in (None, *range(k+1)):
                best = [x for x in valid if p is None or x[1] <= p]
                call = lambda: partition(rows, cycles, max_cycles=cap, max_pages=pages, page_bytes=size,
                                         group_fee=fee, max_groups=p)
                if not best:
                    reject(call)
                else:
                    plan = call()
                    assert (plan.paid_bytes + fee*plan.groups, plan.groups) == min(best)
                    assert plan.paid_bytes == prices(rows, plan.cuts, size)
                trials += 1
    reject(lambda: partition([[(1, h(1), h(2))], [(1,h(3),h(4))]], [1,1], max_cycles=2, max_pages=1))
    reject(lambda: partition([[]], [4], max_cycles=3, max_pages=0))
    return dict(worker_budget_trials=trials, enumerated_schedules=scheduled)


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
