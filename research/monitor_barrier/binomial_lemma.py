"""Exhaustive check of the dynamization counting lemma used in the barrier proof.

Units arrive one at a time as new components (oldest first).  Any contiguous group of
>= 2 components may be merged; every element of the merged component is rewritten once.
At most K components may exist after each step, and no element may be rewritten more
than r times.  N(K, r) = maximum number of units that can ever be inserted.
Fact checked: N(K, r) = C(K + r, r + 1), hence log2 n <= K + r.
"""
from functools import lru_cache
from math import comb
import json

def N(K, r):
    @lru_cache(maxsize=None)
    def f(state):
        best = 0
        if len(state) < K:
            best = 1 + f(state + (0,))
        for i in range(len(state)):
            for j in range(i + 2, len(state) + 1):
                c = max(state[i:j]) + 1
                if c <= r:
                    best = max(best, f(state[:i] + (c,) + state[j:]))
        return best
    return f(())

rows = []
ok = True
for K in range(1, 7):
    for r in range(0, 6):
        n = N(K, r)
        rows.append((K, r, n, comb(K + r, r + 1)))
        ok &= n == comb(K + r, r + 1)
print(rows)
print("all match C(K+r,r+1):", ok)
json.dump({"rows": rows, "all_match": ok}, open("binomial_lemma_result.json", "w"))
