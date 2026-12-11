#!/usr/bin/env python3
"""Entropy remark at the end of 8.3: log2 C(2^TB, n) vs n(TB - log2 n + 1.44) vs the Elias-Fano size of the prototype's encoder
(n*l low bits + n ones + (max_tag >> l) zeros + 5 header bytes), and the i.i.d. bound n*TB - log2 n!."""
import math, random
def log2_binom(U, n):
    return (math.lgamma(U + 1) - math.lgamma(n + 1) - math.lgamma(U - n + 1)) / math.log(2)
def ef_bits(tags, tb):
    n = len(tags); l = 0
    while l < tb and (n << (l + 1)) <= (1 << tb): l += 1
    return 8 * 5 + 8 * ((n * l + n + (max(tags) >> l) + 7) // 8), l
for tb in (36, 40, 44):
    for n in (10**3, 10**4, 10**5, 10**6):
        U = 1 << tb
        exact = log2_binom(U, n); approx = n * (tb - math.log2(n) + 1.44)
        iid = n * tb - math.lgamma(n + 1) / math.log(2)
        rnd = random.Random(1); tags = sorted(rnd.randrange(U) for _ in range(n))
        ef, l = ef_bits(tags, tb)
        print(f"TB={tb} n={n:>7}: log2C={exact/n:8.4f} b/tag  formula={approx/n:8.4f}  iid(nTB-log2 n!)={iid/n:8.4f}  EF={ef/n:8.4f} (l={l})  EF/log2C={ef/exact:.4f}")
