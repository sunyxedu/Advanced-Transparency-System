"""Check lookup depth and allocated terminal tables across publication cadences."""

from bisect import bisect_right
import json
from random import Random

from original_cut_locator import CutLocator, Versions


def depth_bound(bits, table_bits):
    levels = 1
    while bits > table_bits:
        bits = (bits+1)//2
        levels += 1
    return levels


def shape(roots):
    pending, nodes, slots = list(roots), 0, 0
    while pending:
        node = pending.pop()
        nodes += 1
        if node.table is not None:
            slots += len(node.table)
        if node.children is not None:
            pending.extend(node.children.values())
            pending.append(node.summary)
    return nodes, slots


def check():
    exhaustive = 0
    for bits in range(1, 4):
        size = 1 << bits
        for mask in range(1, 1 << size):
            pairs = [(i, i) for i in range(size) if mask & (1 << i)]
            for table_bits in (1, 2, 3):
                node = Versions(pairs, bits, table_bits)
                for i in range(-1, size+1):
                    row, levels = node.find(i)
                    assert row == max((x for x, _ in pairs if x <= i), default=None)
                    assert levels <= depth_bound(bits, table_bits)
                    exhaustive += 1
    rng, records, truth = Random(198), [], {}
    n = 2048
    for i in range(n):
        keys = (0, i, i%13, i%13, rng.randrange(80)) if i%5 else ()
        raw = i.to_bytes(3, 'big')
        records.append((keys, raw))
        for key in set(keys):
            truth.setdefault(key, []).append(i)
    cases = []
    for stride in (1, 4, 16, 128, 512, 2048):
        cuts = [0, *range(stride, n+1, stride), n, n]
        server = CutLocator(records, cuts)
        bound = depth_bound(server.cut_bits, server.table_bits)
        checks = maximum = 0
        for j, size in enumerate(cuts):
            for key in (0, 1, 5, 12, 53, 1000, n, rng.randrange(n)):
                got, steps = server.latest(key, j)
                places = truth.get(key, ())
                at = bisect_right(places, size-1)
                expected = None if not at else (places[at-1], records[places[at-1]][1])
                assert got == expected and steps <= bound
                maximum = max(steps, maximum)
                checks += 1
        nodes, slots = shape(server.keys.values())
        events = sum(map(len, truth.values()))
        assert nodes <= events*((1 << bound)-1)
        assert slots <= nodes*(1 << server.table_bits)
        cases.append(dict(stride=stride, cuts=len(cuts), queries=checks, nodes=nodes,
                          terminal_cells=slots, observed_depth=maximum, depth_bound=bound))
    return dict(exhaustive_queries=exhaustive, records=n, cases=cases, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
