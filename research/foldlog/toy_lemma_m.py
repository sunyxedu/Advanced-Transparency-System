"""Brute-force sanity check of Lemma M over a tiny field: count the bad z for structured and random inputs and compare with the
bound l*N of the statement.  (When the words are jointly close to codewords the proof gives l*delta*N; when they are not, the bad z
all lie in S, which has at most l*N elements.  The largest counts come from the second case: errors on one common set of
delta*N + 1 positions, the example of Remark 1.1 in the proximity-gaps paper, give up to l*(delta*N + 1) bad z.  An earlier version
of this script did not try that family and its summary line wrongly suggested l*delta*N as the maximum; the second proof review
pointed it out.)"""
import itertools, random, sys
P = 97; N = 8; n = 2; g = pow(5, (P - 1) // N, P)        # D = subgroup of order 8, code = polynomials of degree < 2 (rate 1/4)
D = [pow(g, i, P) for i in range(N)]; assert len(set(D)) == N
T = 5                                                   # agreement sets of size >= (1 - delta) N with delta = 3/8 = (1 - rho)/2
def interp_ok(points):
    """is there a polynomial of degree < n through all the points (x, y)?"""
    (x0, y0), (x1, y1) = points[0], points[1]; s = (y1 - y0) * pow(x1 - x0, P - 2, P) % P; c = (y0 - s * x0) % P
    return all((s * x + c) % P == y for x, y in points[2:])
SETS = [A for k in range(T, N + 1) for A in itertools.combinations(range(N), k)]
def bad_count(us):
    l = len(us) - 1; bad = 0
    for z in range(P):
        uz = [sum(pow(z, i, P) * us[i][x] for i in range(l + 1)) % P for x in range(N)]
        for A in SETS:
            if interp_ok([(D[x], uz[x]) for x in A]) and any(not interp_ok([(D[x], u[x]) for x in A]) for u in us): bad += 1; break
    return bad
rnd = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1); worst = {}
for trial in range(int(sys.argv[2]) if len(sys.argv) > 2 else 300):
    l = rnd.choice([1, 2, 3]); kind = rnd.choice(["codewords+errors", "random", "errors on one shared set of delta*N", "errors on one shared set of delta*N+1", "errors on one shared set of delta*N+1"])
    us = []
    E = rnd.sample(range(N), 4 if kind.endswith("+1") else 3)
    for i in range(l + 1):
        if kind == "random": u = [rnd.randrange(P) for _ in range(N)]
        else:
            s, c = rnd.randrange(P), rnd.randrange(P); u = [(s * x + c) % P for x in D]
            pos = E if kind.startswith("errors on one shared set") else rnd.sample(range(N), rnd.randrange(0, 4))
            for x in pos: u[x] = (u[x] + rnd.randrange(1, P)) % P
        us.append(u)
    b = bad_count(us); key = (l, kind); worst[key] = max(worst.get(key, 0), b)
    assert b <= l * N, ("Lemma M violated", us, b)
for k in sorted(worst): print("l = %d, %-38s: largest number of bad z over the trials = %2d   (bound of the lemma l*N = %d; l*(delta*N+1) = %d; |K| = %d)" % (k[0], k[1], worst[k], k[0] * N, k[0] * 4, P))
print("Lemma M over F_%d, |D| = %d, degree < %d, delta = 3/8: no violation of the bound l*N in %d instances; largest counts of bad z for l = 1, 2, 3: %s (bound %s)" % (
    P, N, n, sum(1 for _ in range(int(sys.argv[2]) if len(sys.argv) > 2 else 300)), [max(v for k, v in worst.items() if k[0] == l) for l in (1, 2, 3)], [l * N for l in (1, 2, 3)]))
