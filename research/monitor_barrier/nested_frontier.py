"""Exact capacity of nested merge schedules under logarithmic index costs.

A run of s entries costs w(s) = ceil(log2 s) + 1 to search (trie path + bucket).
  L : at every instant, sum of w over the runs that currently exist      (lookup)
  M : for every entry, sum of w over every run it was ever part of       (owner monitoring)
N(L, M) = most entries a nested schedule can absorb within both budgets:
  build a first run of m entries (recursively, leaving w(m) of M for the final merge),
  keep it forever, and continue on the right with lookup budget L - w(m).
"""
import sys
from functools import lru_cache
sys.setrecursionlimit(100000)

def w(s):
    return (s - 1).bit_length() + 1

CAP = 1 << 70

@lru_cache(maxsize=None)
def N(L, M):
    if L < 1 or M < 1:
        return 0
    best = 1 + N(L - 1, M)            # a single entry kept as its own run
    # first block of m entries merged into one run with weight c = w(m)
    for c in range(2, min(L, M) + 1):
        m = min(N(L, M - c), 1 << (c - 1), CAP)   # w(m) <= c  <=>  m <= 2^(c-1)
        if m < 2:
            continue
        cand = m + N(L - c, M)
        if cand > best:
            best = cand
    return min(best, CAP)

def min_budget(h, ratio_num=1, ratio_den=1):
    """smallest B with N(B*ratio, B) >= 2^h  (L = ratio*B, M = B)."""
    B = 1
    while N(B * ratio_num // ratio_den, B) < (1 << h):
        B += 1
    return B

if __name__ == "__main__":
    print("h  merkle2(L,M)   balanced B (L=M)   B/M_merkle2   L=1.5M: (L,M)   M-only-min at L=merkle2")
    for h in [8, 10, 12, 16, 20, 24, 30, 36, 40]:
        Lm, Mm = h * (h + 1) // 2, (h + 1) * (h + 2) // 2
        B = min_budget(h)
        B2 = min_budget(h, 3, 2)
        M3 = 1
        while N(Lm, M3) < (1 << h):
            M3 += 1
        print(h, (Lm, Mm), B, round(B / Mm, 3), (B2 * 3 // 2, B2), M3, flush=True)
