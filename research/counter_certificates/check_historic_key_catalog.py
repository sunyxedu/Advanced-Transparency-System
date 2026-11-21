"""Check sampled ordinal ranks, static weighted ancestors and every incremental catalog boundary."""

from bisect import bisect_right
from itertools import permutations, product
import json
from random import Random

from historic_key_catalog import Catalog, Catalogs, SampledRanks


def check():
    rng = Random(7182)
    rank_cases = birth_cases = online_cases = 0
    for bits in (1, 2, 4, 8, 16, 65, 256):
        maximum = (1 << bits) - 1
        data = sorted({rng.getrandbits(bits) for _ in range(4*bits+1)})
        rank = SampledRanks(bits, data)
        for target in [*data, *(v-1 for v in data), *(v+1 for v in data), -1, maximum+1]:
            assert rank.floor(target) == bisect_right(data, target)-1
            rank_cases += 1
    for n in range(1, 6):
        for born in product(range(3), repeat=n):
            items = list(zip(range(0, 2*n, 2), born, strict=True))
            tree = Catalog(items, 5, 4)
            for x in range(-1, 2*n+1):
                for t in range(3):
                    assert tree.find(x, t) == max((k for k, b in items if k <= x and b <= t), default=None)
                    birth_cases += 1
    for order in permutations(range(5)):
        archive = Catalogs(2, 8, 8)
        items = []
        for t, x in enumerate(order):
            archive.add(x*2, t//2)
            items.append((x*2, t//2))
            for q in range(11):
                for when in range(3):
                    assert archive.find(q, when) == max((k for k, b in items if k <= q and b <= when), default=None)
                    online_cases += 1
    for order in (list(range(580)), list(reversed(range(580))), rng.sample(range(580), 580)):
        archive = Catalogs(4, 16, 16)
        items = []
        for t, x in enumerate(order):
            archive.add(x*2, t)
            items.append((x*2, t))
            for _ in range(5):
                limit, when = rng.randrange(1160), rng.randrange(t+1)
                assert archive.find(limit, when) == max((k for k, b in items if k <= limit and b <= when), default=None)
                online_cases += 1
        assert sum(len(c.items) for c in archive.levels if c is not None) == len(items)
    return dict(sampled_rank_cases=rank_cases, weighted_birth_cases=birth_cases, incremental_cases=online_cases)


if __name__ == '__main__':
    print(json.dumps(check()))
