#!/usr/bin/env python3
# Exhaustive check of the per-slot lexicographic order gadget (t2_lemmas.md L2).
# Tiny model: 2 limbs of 4 bits (base 16), sentinel C=15 per limb.
# Per-slot columns: l1,l2 (left key), n1,n2 (folded neighbor = f(omega x) possibly folded),
# eq1,eq2 in {0,1}; p0=1,p1,p2 = prefix products; first_j = p_{j-1}(1-eq_j);
# d_j = first_j*(n_j - l_j - 1); d_j = d_j_lo + 16*d_j_hi with d_j_lo,d_j_hi in [0,16).
#
# Claim: constraints SAT  <=>  (l == n) or (n >_lex l)     [non-strict order, duplicates allowed]
# where >_lex is lexicographic on (limb1, limb2) with limb1 most significant.

def sat(l, n):
    l1, l2 = l; n1, n2 = n
    # try all eq assignments; p, first, d are then determined
    for eq1 in (0, 1):
        for eq2 in (0, 1):
            # eq_j * (l_j - n_j) = 0
            if eq1 * (l1 - n1) != 0: continue
            if eq2 * (l2 - n2) != 0: continue
            p1 = eq1              # p0 = 1
            p2 = p1 * eq2
            f1 = 1 * (1 - eq1)    # first_1 = p0*(1-eq1)
            f2 = p1 * (1 - eq2)   # first_2 = p1*(1-eq2)
            if f1 + f2 != 1 - p2: continue
            # d_j = first_j*(n_j - l_j - 1); need decomposition d = lo + 16*hi, 0<=lo,hi<16
            ok = True
            for j, (lj, nj, fj) in enumerate(((l1, n1, f1), (l2, n2, f2))):
                d = fj * (nj - lj - 1)
                if not (0 <= d < 256): ok = False; break
                lo, hi = d % 16, d // 16
                if not (0 <= lo < 16 and 0 <= hi < 16): ok = False; break
            if ok: return True
    return False

def lex_ge(l, n):
    return n >= l  # lex on (l1,l2) equals integer order of the packed value

bad = 0
seen = 0
for l1 in range(16):
    for l2 in range(16):
        for n1 in range(16):
            for n2 in range(16):
                l = (l1, l2); n = (n1, n2)
                s = sat(l, n); want = (l == n) or lex_ge(l, n)
                seen += 1
                if s != want:
                    bad += 1
                    if bad <= 10:
                        print("MISMATCH", l, n, "sat=", s, "want=", want)
print(f"checked {seen} pairs, mismatches: {bad}")

# Also verify the wrap/boundary cases that rely on the folded neighbor n = C = (15,15):
# for every left key l, sat(l, (15,15)) must be True (sentinel neighbor always allowed).
badC = 0
for l1 in range(16):
    for l2 in range(16):
        if not sat((l1, l2), (15, 15)):
            badC += 1
print("wrap/boundary sentinel-neighbor failures:", badC)
