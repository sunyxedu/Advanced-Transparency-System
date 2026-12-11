from functools import lru_cache
from itertools import combinations
from math import comb

def F(K, r):
    @lru_cache(maxsize=None)
    def f(state):
        best = 0
        if len(state) < K:
            best = 1 + f(tuple(sorted(state + (0,))))
        m = len(state)
        seen = set()
        for size in range(2, m + 1):
            for sub in combinations(range(m), size):
                c = max(state[i] for i in sub) + 1
                if c > r:
                    continue
                rest = tuple(sorted([state[i] for i in range(m) if i not in sub] + [c]))
                seen.add(rest)
        for s in seen:
            best = max(best, f(s))
        return best
    return f(())

for K, rs in ((7, range(0, 6)), (8, range(0, 5)), (2, range(6, 13)), (3, range(6, 11)), (4, range(6, 9))):
    for r in rs:
        n = F(K, r)
        print(K, r, n, comb(K + r, r + 1), 'OK' if n == comb(K + r, r + 1) else 'MISMATCH', flush=True)
