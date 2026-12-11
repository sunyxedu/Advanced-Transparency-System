"""Anytime-constrained exact DP in the run-partition model (types R and S(0)).

Peaks of the binary skeleton are partitioned into R-indexed dyadic blocks.
  lookup cost of a peak  = sum over its blocks of (level+1)
  owner cost of an entry = sum over every R block that ever serves it of (level+1)
                           plus 1 per S(0) node on a used path
Constraint (anytime): for every time t,  L(t) <= (1+eps) * Lambda(t) + add,
where Lambda(t) = max_{t'<=t} sum_{set bits i of t'} (i+1) is Merkle^2's running worst case.
Objective: minimise the worst owner cost M_max at n = 2^h.
"""
import sys
from functools import lru_cache
from fractions import Fraction

def lam(j):  # all-ones below level j
    return j * (j + 1) // 2

def Lam_local(j_half):  # running max of Merkle^2 cost at t' <= 2^{j_half}
    return max(lam(j_half), j_half + 1)

def make(eps_num, eps_den, add):
    num = eps_den + eps_num  # budget multiplier numerator; costs scaled by eps_den

    def pr(states):
        states = sorted(set(states))
        kept = []
        for s in states:
            if not any(k[0] <= s[0] and k[1] <= s[1] and k[2] <= s[2] for k in kept):
                kept.append(s)
        return kept

    @lru_cache(maxsize=None)
    def sub(j, s1, s2):
        """Pareto set of (c, m0, mun) for a level-j subtree whose inner times r satisfy
        den*L(r) <= max(s1, s2 + num*Lambda(r))."""
        if j == 0:
            return ((1, 1, 0),)
        out = []
        A = sub(j - 1, s1, s2)
        for ca, m0a, muna in A:
            flat = max(s1, s2 + num * Lam_local(j - 1)) - eps_den * ca
            if flat < 0:
                continue
            t2 = s2 + num * j - eps_den * ca
            # clip the flat part: beyond this no inner constraint can bind
            B = sub(j - 1, min(flat, CAP), min(t2, CAP))
            for cb, m0b, munb in B:
                mun = max(m0a, munb)
                out.append((j + 1, j + 1 + mun, mun))                    # R
                out.append((ca + cb, 1 + max(m0a, m0b), mun))            # S(0)
        return tuple(pr(out))

    return sub, num

if __name__ == "__main__":
    hmax = int(sys.argv[1])
    for eps in [Fraction(0), Fraction(1, 8), Fraction(1, 4), Fraction(1, 2), Fraction(1)]:
        den = eps.denominator
        row = []
        for h in range(2, hmax + 1):
            CAP = den * (3 * lam(h + 1) + 8)
            sub, num = make(eps.numerator, den, 0)
            best = None
            # root at offset 0: s1 = add, s2 = add (U = V = 0)
            for c, m0, mun in sub(h, 0, 0):
                # completion time t = 2^h: single peak
                if den * c <= num * max(lam(h), h + 1):
                    best = m0 if best is None else min(best, m0)
            m2 = sum(j + 1 for j in range(h + 1))
            row.append((h, m2, best))
        print("eps", eps, row, flush=True)
