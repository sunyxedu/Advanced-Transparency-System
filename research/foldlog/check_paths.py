"""Exhaustive check of the path lemma used for auditor-free catch-up.

waypoints(s, t): greedy decomposition of (s, t] into maximal aligned dyadic steps (same rule as the Rust `catchup` driver).
Lemma: let s < r < t, and let (u, v) be the step of waypoints(s, t) with u < r <= v.  Then for every y >= v, v is a waypoint of
waypoints(r, y).  Hence a reader who looked up at epoch r and later catches up to any epoch >= v is linked, through verified span
proofs, to the path of an owner who caught up from s to t.
Also checked: every step is an aligned power-of-two interval, and the number of steps is at most 2*ceil(log2(t - s + 1)).
"""
import sys
from math import ceil, log2

def waypoints(s, t):
    v, cur = [s], s
    while cur < t:
        step = 1
        while cur % (2 * step) == 0 and cur + 2 * step <= t:
            step *= 2
        cur += step
        v.append(cur)
    return v

def main(limit):
    paths = {(s, t): waypoints(s, t) for s in range(0, limit + 1) for t in range(s + 1, limit + 1)}
    for (s, t), w in paths.items():
        for a, b in zip(w, w[1:]):
            step = b - a
            assert step & (step - 1) == 0 and a % step == 0, (s, t, a, b)
        assert len(w) - 1 <= 2 * max(1, ceil(log2(t - s + 1))), (s, t, len(w) - 1)
    triples = linked = 0
    for (s, t), w in paths.items():
        nodes = set(w)
        for r in range(s + 1, t):
            v = min(x for x in w if x >= r)
            for y in range(max(v, r + 1), limit + 1):
                triples += 1
                linked += v in paths[(r, y)] if r != y else 1
                assert v == r or v in paths[(r, y)], (s, r, t, v, y)
    longest = max(len(w) - 1 for w in paths.values())
    print("limit %d: %d paths, longest %d steps; %d (s, r, t, y) cases checked, all linked: %s" % (limit, len(paths), longest, triples, linked == triples))

if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 96)
