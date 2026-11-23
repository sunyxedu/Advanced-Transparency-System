"""Enumerate all affordable disjoint source intervals and the dense-subgraph cold activation reduction."""

from itertools import combinations
from random import Random
import json

from gap_archive_selection import Candidate, select


def utility(items, activation, selected, budget):
    chosen = sorted((items[i] for i in selected), key=lambda item: item.start)
    if any(a.end > b.start for a, b in zip(chosen, chosen[1:])) or sum(x.prover_words for x in chosen) > budget:
        return None
    return (sum(max(0, sum(x.savings[j] for x in chosen) - paid) for j, paid in enumerate(activation))
            - sum(x.publisher_fee for x in chosen))


def main():
    rng = Random(42673)
    patterns = graphs = 0
    for _ in range(420):
        n = rng.randint(0, 9)
        setup = tuple(rng.randrange(13) for _ in range(rng.randint(1, 4)))
        items = []
        for _ in range(n):
            a = rng.randrange(12)
            items.append(Candidate(a, a + rng.randint(1, 4), rng.randint(1, 5), rng.randint(0, 9),
                                   tuple(rng.randint(-3, 12) for _ in setup)))
        budget = rng.randint(0, 15)
        best = 0
        for k in range(n + 1):
            for take in combinations(range(n), k):
                val = utility(items, setup, take, budget)
                if val is not None:
                    best = max(best, val)
                patterns += 1
        price, chosen, readers = select(items, setup, budget)
        assert price == -best and utility(items, setup, chosen, budget) == best
        assert best == sum(sum(items[x].savings[j] for x in chosen) - setup[j] for j in readers) - sum(
            items[x].publisher_fee for x in chosen)
    for n in range(2, 6):
        possible = list(combinations(range(n), 2))
        graphs_here = range(1 << len(possible)) if n <= 4 else rng.sample(range(1 << len(possible)), 55)
        for mask in graphs_here:
            edges = [e for j, e in enumerate(possible) if mask >> j & 1]
            items = [Candidate(i, i + 1, 1, 0, tuple(2 if i in pair else 0 for pair in edges)) for i in range(n)]
            for w in range(1, n + 1):
                true = max(sum(a in vs and b in vs for a, b in edges) for vs in combinations(range(n), w))
                assert select(items, (3,) * len(edges), w)[0] == -true
                graphs += 1
    print(json.dumps(dict(enumerated_archives=patterns, graph_and_cap_instances=graphs)))


if __name__ == "__main__":
    main()
