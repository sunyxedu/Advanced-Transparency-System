import sys
from functools import lru_cache
from exact_small import w
sys.setrecursionlimit(100000)
L, M = int(sys.argv[1]), int(sys.argv[2])

@lru_cache(maxsize=None)
def cl(c):
    out = {c: ()}
    m = len(c)
    for i in range(m):
        for j in range(i + 2, m + 1):
            grp = c[i:j]; S = sum(g[0] for g in grp); mx = max(max(g[3], 0) for g in grp); a = j - i
            opts = []
            if mx + w(S) <= M: opts.append(((S, w(S), w(S) - 1, mx + w(S)), "FULL"))
            for d in range(1, min(g[2] for g in grp) + 1):
                if mx + d + a - 1 <= M: opts.append(((S, sum(g[1] for g in grp) - (a - 1) * d, d, mx + d + a - 1), "SHARE%d" % d))
            for o, name in opts:
                nc = c[:i] + (o,) + c[j:]
                for k, v in cl(nc).items():
                    if k not in out: out[k] = ((name, i, j),) + v
    return out

@lru_cache(maxsize=None)
def best(state):
    res = (0, None, None)
    for cfg, ops in cl(state + ((1, 1, 0, -1),)).items():
        fin = tuple((s, c, sp, 1 if mx == -1 else mx) for (s, c, sp, mx) in cfg)
        if all(f[3] <= M for f in fin) and sum(f[1] for f in fin) <= L:
            r = 1 + best(fin)[0]
            if r > res[0]: res = (r, fin, ops)
    return res

st = ()
while True:
    r, fin, ops = best(st)
    if fin is None: break
    print("after entry: ops", ops, "-> (size,c,sp,paid)", fin)
    st = fin
