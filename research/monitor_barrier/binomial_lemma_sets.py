"""Same counting question in the unordered model: components are sets, a new unit may be
placed anywhere, and ANY subset of >= 2 components may be merged.  This is the model the
coarse-graining step of the barrier proof actually needs."""
from functools import lru_cache
from itertools import combinations
from math import comb
import json

def F(K, r):
    @lru_cache(maxsize=None)
    def f(state):                      # sorted tuple of per-component max rewrite counts
        best = 0
        if len(state) < K:
            best = 1 + f(tuple(sorted(state + (0,))))
        m = len(state)
        for size in range(2, m + 1):
            for sub in combinations(range(m), size):
                c = max(state[i] for i in sub) + 1
                if c <= r:
                    rest = [state[i] for i in range(m) if i not in sub]
                    best = max(best, f(tuple(sorted(rest + [c]))))
        return best
    return f(())

rows, ok, weak = [], True, True
for K in range(1, 7):
    for r in range(0, 6):
        n = F(K, r)
        rows.append((K, r, n, comb(K + r, r + 1)))
        ok &= n == comb(K + r, r + 1)
        weak &= n <= (r + 2) ** (K - 1)
print(rows)
print("unordered model matches C(K+r,r+1):", ok, "| elementary bound (r+2)^(K-1) holds:", weak)
json.dump({"rows": rows, "matches_binomial": ok, "elementary_bound_holds": weak}, open("binomial_lemma_sets_result.json", "w"))
