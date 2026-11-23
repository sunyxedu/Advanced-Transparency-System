"""Independently enumerate triangular native decoding witnesses and authenticate repeated contents under both original trees."""

from hashlib import sha256
from itertools import combinations, permutations, product
import json
from random import Random

from check_payload_match_game import OUT
from ct_cold_disclosure import TreeHash
import nested_postings as native
from native_payload_peeling import Anchor, exact_count, plan, recover, split_byte
from rank_page_cover import Directory


def maximum_ur(d, edges):
    for size in range(min(d, len(edges)), 0, -1):
        for cols in combinations(range(d), size):
            for rows in combinations(edges, size):
                possible = 0
                for assignment in permutations(cols):
                    if all(p in e for p, e in zip(assignment, rows)):
                        possible += 1
                        if possible == 2:
                            break
                if possible == 1:
                    return size
    return 0


def run():
    rng = Random(8152)
    graphs = []
    for n in (1, 2, 3):
        graphs.extend((n, [{p for p in range(n) if mask >> (i * n + p) & 1} for i in range(n)])
                      for mask in range(1 << (n * n)))
    for _ in range(120):
        n = rng.randrange(3, 6)
        graphs.append((n, [{p for p in range(n) if rng.randrange(3) == 0} for _ in range(n)]))
    for n, edges in graphs:
        minimum = exact_count(n, edges)
        assert minimum == n - maximum_ur(n, edges)
        schedule = plan(n, edges)
        pending = set(range(n))
        for p, e in schedule:
            assert e is None or pending & edges[e] == {p}
            pending.remove(p)
        assert not pending and sum(e is None for _, e in schedule) >= minimum
        # One original whole-frame RFC root does not change peelability when every item already has an original group.
        if set().union(*edges) == set(range(n)):
            assert minimum == exact_count(n, [*edges, set(range(n))])
    checked = 0
    for n in range(2, 18):
        source = [sha256(bytes([i % 4])).digest() + bytes([i % 4]) for i in range(n)]
        raw = Directory(TreeHash, False)
        group = native.Group()
        for p, v in enumerate(source):
            h = TreeHash.leaf(v)
            raw.append_leaf(h)
            group.append(native.Node.single(p, h))
        for constraint in (Anchor(True, range(n), raw.root()), Anchor(False, tuple(range(n)), group.root().ref)):
            for back in (0, 2, 9):
                for hidden in set(source):
                    selected = {p for p, v in enumerate(source) if v == hidden}
                    hashes = [None if p in selected else TreeHash.leaf(v) for p, v in enumerate(source)]
                    part, _ = split_byte(hidden, back)
                    value, h, trials, _ = recover(part, back, constraint, selected, hashes)
                    assert value == hidden and h == TreeHash.leaf(hidden) and trials <= 256
                    checked += 1
    return dict(graphs=len(graphs), genuine_raw_and_posting_peels=checked)


if __name__ == "__main__":
    r = run()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "peeling-finite.json").write_text(json.dumps(r, indent=2) + "\n")
    print(r)
