"""Small-field check of the exact-read lemma (Lemma 2).

Over F_257 the bad challenges are frequent enough to count.  A server corrupts one committed row entry at
the top level and makes every fold layer on the victim's path consistent with it (the adaptive strategy);
everything else is honest.  The lemma predicts that the path is accepted only when a challenge hits a bad
value: xi_top = 0 (1 value), or alpha_i makes the single-coordinate error fold to zero (2^a - 1 values) at
one of the folds below.  Prediction to first order: (1 + (2^a - 1) * folds) / p.
"""
import random, sys
P = 257; G5 = 3                      # 3 generates F_257^*
def root(k): return pow(G5, (P - 1) >> k, P)
def inv(a): return pow(a, P - 2, P)
def evalp(co, x):
    r = 0
    for c in reversed(co): r = (r * x + c) % P
    return r

def trial(rng, a, levels, j0, rho, cols):
    J = [j0 + a * i for i in range(levels)]; top = levels - 1
    dom = lambda i: [pow(root(J[i] + rho), t, P) for t in range(1 << (J[i] + rho))]
    # honest tables: random polynomials of degree < n_i per column
    tabs = [[[rng.randrange(P) for _ in range(1 << J[i])] for _ in range(cols)] for i in range(levels)]
    xi = [rng.randrange(P) for _ in range(levels)]; al = [rng.randrange(P) for _ in range(levels)]
    def inj(i, x, row=None):
        row = row if row is not None else [evalp(c, x) for c in tabs[i]]
        s, pw = 0, xi[i]
        for v in row: s = (s + pw * v) % P; pw = pw * xi[i] % P
        return s
    def fold(vals, alpha, x):
        n = 1 << a; zi = inv(root(a)); t = alpha * inv(x) % P; acc, tp = 0, 1
        for i in range(n):
            c = sum(vals[k] * pow(zi, i * k, P) for k in range(n)) % P
            acc = (acc + c * inv(n) * tp) % P; tp = tp * t % P
        return acc
    # honest chain as full arrays
    g = [None] * levels; D = [dom(i) for i in range(levels)]
    g[top] = [inj(top, x) for x in D[top]]
    for i in range(top - 1, -1, -1):
        m = len(D[i]); g[i] = [(fold([g[i + 1][r + k * m] for k in range(1 << a)], al[i + 1], D[i + 1][r]) + inj(i, D[i][r])) % P for r in range(m)]
    # victim: a systematic point of the top level; corrupt column 0 of its row by delta
    slot = rng.randrange(1 << J[top]); idx = slot << rho; delta = rng.randrange(1, P)
    row = [evalp(c, D[top][idx]) for c in tabs[top]]; row[0] = (row[0] + delta) % P
    gp = [list(x) for x in g]                       # the committed (adaptively patched) layers
    gp[top][idx] = inj(top, D[top][idx], row)       # top check passes by construction
    i = top; cur = idx
    while i > 0:
        m = len(D[i - 1]); r = cur % m
        h = fold([gp[i][r + k * m] for k in range(1 << a)], al[i], D[i][r])
        if i - 1 > 0: gp[i - 1][r] = (h + inj(i - 1, D[i - 1][r])) % P   # keep the next layer consistent
        else: return (h + inj(0, D[0][r])) % P == g[0][r]              # final polynomial is the honest one
        i -= 1; cur = r

if __name__ == "__main__":
    T = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    rng = random.Random(20261130)
    for (a, levels) in [(1, 3), (2, 3), (1, 4)]:
        acc = sum(trial(rng, a, levels, 1, 1, 3) for _ in range(T))
        pred = (1 + ((1 << a) - 1) * (levels - 1)) / P
        print("arity 2^%d, %d levels: accepted %d of %d = %.4f; predicted %.4f" % (a, levels, acc, T, acc / T, pred))
