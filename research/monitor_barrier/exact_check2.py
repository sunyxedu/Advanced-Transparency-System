import sys, json
from exact_small import N, brute
res, bad = [], 0
pairs = [(L, M) for L in range(1, 11) for M in range(1, 11) if L * M <= 64] + [(9, 9), (10, 8), (8, 10), (11, 6), (6, 11)]
for L, M in sorted(set(pairs)):
    a, b = N(L, M), brute(L, M, True)
    res.append((L, M, a, b)); bad += a != b
    if a != b: print("MISMATCH", L, M, a, b, flush=True)
print("contiguous cases", len(res), "mismatches", bad, "largest capacity checked", max(r[3] for r in res))
res2, bad2 = [], 0
for L in range(1, 8):
    for M in range(1, 8):
        if L + M <= 11:
            a, c = N(L, M), brute(L, M, False)
            res2.append((L, M, a, c)); bad2 += a != c
print("arbitrary-subset cases", len(res2), "mismatches", bad2, "largest capacity", max(r[3] for r in res2))
json.dump({"contiguous": res, "arbitrary": res2}, open("exact_small_result.json", "w"))
