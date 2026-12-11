from functools import lru_cache
from itertools import combinations
from math import comb
import sys
sys.setrecursionlimit(100000)
NEG = -10**9

def T(K, r):
    @lru_cache(maxsize=None)
    def g(state):
        best = 0 if len(state) == 1 else NEG
        m = len(state)
        if m < K:
            v = g(tuple(sorted(state + (0,))))
            if v > NEG // 2:
                best = max(best, 1 + v)
        seen = set()
        for size in range(2, m + 1):
            for sub in combinations(range(m), size):
                c = max(state[i] for i in sub) + 1
                if c > r:
                    continue
                seen.add(tuple(sorted([state[i] for i in range(m) if i not in sub] + [c])))
        for s in seen:
            v = g(s)
            if v > NEG // 2:
                best = max(best, v)
        return best
    return g(())

for K in range(1, 7):
    for r in range(0, 5):
        t = T(K, r)
        print(K, r, t, comb(K + r - 1, r), 'OK' if t == comb(K + r - 1, r) else 'MISMATCH', flush=True)
