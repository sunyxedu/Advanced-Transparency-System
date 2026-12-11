#!/usr/bin/env python3
# Exhaustive check of the density constraint family (t2_lemmas.md L2, constraints 3-4)
# small model: n slots, wrap one-hot at slot n-1 (one-hot machinery taken as given).
# Corrected fold: occ_f := s_occ*(1-wrap)  -> 0 at the wrap slot (constraint 3 vacuous there).
# Recurrence fold: sf := s_osum + wrap*((occ_sum + s_occ) - s_osum).
# Constraints:
#   (c3) occ_f(r)*(1-occ(r)) == 0 for all r
#   (c4a) sf(r) - occ_sum(r) - s_occ(r) == 0 for all r
#   (c4b) occ_sum(0) == occ(0)          (z0 one-hot at slot 0)
#   (c4c) occ_sum(n-1) == M             (endr one-hot at slot n-1; M the digest value)
# Claim (soundness): SAT(occ, occ_sum, M) implies occ = prefix of length M.
# Claim (completeness): every prefix occ with M = its count is SAT (occ_sum = prefix sums).

from itertools import product

def check(n, old_fold=False, verbose=False):
    bad = []
    for occ in product((0, 1), repeat=n):
        for occ_sum in product(range(n + 1), repeat=n):
            for M in range(n + 1):
                s_occ = [occ[(r + 1) % n] for r in range(n)]
                s_osum = [occ_sum[(r + 1) % n] for r in range(n)]
                wrap = [0] * n; wrap[n - 1] = 1
                if old_fold:
                    occ_f = [s_occ[r] + wrap[r] * (1 - s_occ[r]) for r in range(n)]
                else:
                    occ_f = [s_occ[r] * (1 - wrap[r]) for r in range(n)]
                sf = [s_osum[r] + wrap[r] * ((occ_sum[r] + s_occ[r]) - s_osum[r]) for r in range(n)]
                ok = True
                for r in range(n):
                    if occ_f[r] * (1 - occ[r]) != 0: ok = False; break
                    if sf[r] - occ_sum[r] - s_occ[r] != 0: ok = False; break
                if not ok: continue
                if occ_sum[0] != occ[0]: continue
                if occ_sum[n - 1] != M: continue
                # SAT: soundness demands occ be the prefix of length M
                prefix = tuple([1] * M + [0] * (n - M))
                if occ != prefix:
                    bad.append((occ, occ_sum, M))
    # completeness: prefix tables must be SAT with some occ_sum
    comp_bad = []
    for M in range(n + 1):
        occ = tuple([1] * M + [0] * (n - M))
        occ_sum = tuple(min(r + 1, M) for r in range(n))  # prefix sums inclusive
        s_occ = [occ[(r + 1) % n] for r in range(n)]
        s_osum = [occ_sum[(r + 1) % n] for r in range(n)]
        wrap = [0] * n; wrap[n - 1] = 1
        if old_fold:
            occ_f = [s_occ[r] + wrap[r] * (1 - s_occ[r]) for r in range(n)]
        else:
            occ_f = [s_occ[r] * (1 - wrap[r]) for r in range(n)]
        sf = [s_osum[r] + wrap[r] * ((occ_sum[r] + s_occ[r]) - s_osum[r]) for r in range(n)]
        ok = all(occ_f[r] * (1 - occ[r]) == 0 and sf[r] - occ_sum[r] - s_occ[r] == 0 for r in range(n)) \
             and occ_sum[0] == occ[0] and occ_sum[n - 1] == M
        if not ok: comp_bad.append((occ, occ_sum, M))
    return bad, comp_bad

for n in (2, 3, 4):
    bad, comp = check(n, old_fold=False)
    print(f"n={n} corrected fold: soundness violations={len(bad)} completeness violations={len(comp)}")
    if bad and n <= 3:
        print("  example:", bad[0])
bad_old, comp_old = check(2, old_fold=True)
print(f"n=2 OLD (inverted) fold: soundness violations={len(bad_old)} completeness violations={len(comp_old)}")
if comp_old:
    print("  honest counterexample rejected by old fold:", comp_old[0])
