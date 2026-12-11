"""Exact Pareto DP for trie-forest policies on the binary chronological skeleton.

A dyadic node X at level j (2^j entries) with children A (left), B (right) is
  R     : fresh bucket trie of depth j            sp=j, c=j+1
  S(d)  : fresh trie of depth d, then a T-node pairing A's and B's nodes at
          depth d (needs d <= sp(A), sp(B))       sp=d, c=c(A)+c(B)-d
Unit = one opened node (sibling hash or bucket).
State of a subtree: (sp, c, m0, mun, lin)
  m0  : max over entries of distinct nodes the owner must check if X is used from depth 0
  mun : same when X's own nodes are never used (right child under an R parent)
  lin : max over incomplete times inside X of the summed peak costs
"""
import sys

def prune(states):
    # keep non-dominated: larger sp, smaller c, m0, mun, lin
    states = sorted(set(states), key=lambda s: (-s[0], s[1], s[2], s[3], s[4]))
    kept = []
    for s in states:
        dom = False
        for k in kept:
            if k[0] >= s[0] and k[1] <= s[1] and k[2] <= s[2] and k[3] <= s[3] and k[4] <= s[4]:
                dom = True
                break
        if not dom:
            kept.append(s)
    return kept

def step(j, prev, cap):
    out = []
    for a in prev:
        spa, ca, m0a, muna, lina = a
        for b in prev:
            spb, cb, m0b, munb, linb = b
            lin = max(lina, ca + linb, ca)
            if lin > cap:
                continue
            mun = max(m0a, munb)
            # R
            out.append((j, j + 1, j + 1 + mun, mun, lin))
            # S(d)
            for d in range(0, min(spa, spb, j - 1) + 1):
                c = ca + cb - d
                if c > cap:
                    continue
                out.append((d, c, d + 1 + max(m0a, m0b - d), mun, lin))
    return prune(out)

def frontier(h, cap):
    st = [(0, 1, 1, 0, 0)]
    for j in range(1, h + 1):
        st = step(j, st, cap)
    res = {}
    for sp, c, m0, mun, lin in st:
        L = max(lin, c)
        if L <= cap:
            res[L] = min(res.get(L, 10**9), m0)
    pts, best = [], 10**9
    for L in sorted(res):
        if res[L] < best:
            best = res[L]
            pts.append((L, best))
    return pts

if __name__ == "__main__":
    hmax = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    for h in range(2, hmax + 1):
        lmin = h * (h + 1) // 2          # all peaks present, each R: sum_{j<h}(j+1)
        m2 = sum(j + 1 for j in range(0, h + 1))  # Merkle^2 owner of entry 0
        pts = frontier(h, cap=2 * lmin + 4)
        print(h, "Lmin", lmin, "Merkle2 (L,M)=", (max(lmin, h + 1), m2), "frontier", pts[:12], flush=True)
