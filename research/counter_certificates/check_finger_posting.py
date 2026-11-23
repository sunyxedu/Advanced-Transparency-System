"""Verify strict original hash ranges and compare both ends against the published MMB posting control."""

from hashlib import sha256
from itertools import product
import json
from math import log2
from pathlib import Path
from random import Random

import nested_postings as native
import nested_terminal as terminal
from finger_posting import Archive, cost


OUT = Path("tmp/finger-posting-2026-11-23")


def check():
    a, mmb = Archive(), terminal.Archive()
    rows, frozen, cases = [], {}, []
    rng = Random(781)
    windows = 0
    maxima = [0, 0]
    for p in range(16384):
        raw = sha256(p.to_bytes(8, "big")).digest()
        loc = 3 * p + 1
        rows.append((loc, raw))
        a.append(loc, raw)
        mmb.add(native.Node.single(loc, raw))
        n = p + 1
        if n & (n - 1) == 0:
            f, b = a.tree.node, mmb.top.history
            frozen[n] = f
            cases.append(dict(n=n, first=[cost(q, 1, 2, False)[0] for q in (f, b)],
                              last=[cost(q, loc, loc + 1, True)[0] for q in (f, b)],
                              middle=[cost(q, 3 * (n // 2), 3 * (n // 2) + 2, True)[0] for q in (f, b)]))
        if n > 48 and n & (n - 1):
            continue
        samples = product(range(3 * n + 1), repeat=2) if n <= 8 else (
            (rng.randrange(3 * n + 2), rng.randrange(3 * n + 2)) for _ in range(128))
        for a0, b0 in samples:
            lo, hi = sorted((a0, b0))
            start, end = min(n, (lo + 1) // 3), min(n, (hi + 1) // 3)
            content = rows[start:end]
            for last in (False, True):
                proof = native.prove([a.tree.node], lo, hi, last)
                got = native.read((a.tree.node.ref,), lo, hi, last, proof)
                assert got == tuple(content[-1:] if last else content)
                forks, found = cost(a.tree.node, lo, hi, last)
                assert found == [i for i, _ in got] and forks == sum(type(item) is tuple for item in proof)
                if last:
                    bound = 1 + log2(1 + min(end, n - end))
                else:
                    bound = len(content) + 1 + log2(1 + min(start, n - end))
                maxima[int(last)] = max(maxima[int(last)], forks / bound)
                windows += 1
    assert a.joins <= 10 * len(rows) and max(maxima) < 12
    for n, root in frozen.items():
        proof = native.prove([root], 0, 3 * n, False)
        assert native.read((root.ref,), 0, 3 * n, False, proof) == tuple(rows[:n])
    total = mmb.manager.joins
    return dict(windows=windows, nodes=a.joins, maximum_append=a.maximum, native_mmb_joins=total,
                normalized_fork_maxima=maxima, two_ends=cases)


if __name__ == "__main__":
    result = check()
    OUT.mkdir(exist_ok=True, parents=True)
    (OUT / "finite.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
