"""Does node sharing between indexes beat independent indexes?  Exhaustive check, small budgets.

A live structure is (size s, lookup cost c, clean depth sp, max owner cost mx).
Operations on a time-contiguous group of a >= 2 structures:
  FULL      : rebuild one trie.            c = w(S), sp = w(S)-1,           every entry pays w(S)
  SHARE(d)  : fresh top trie of depth d (1 <= d <= min sp), whose leaves hash the a old nodes at
              that prefix.                 c = sum(c_i) - (a-1) d, sp = d,   every entry pays d + a - 1
Any number of operations may be applied in a step.  Budgets as in exact_small.py.
"""
import sys
from functools import lru_cache
from exact_small import N, w
sys.setrecursionlimit(1000000)

def brute_share(L, M, allow_share=True):
    @lru_cache(maxsize=None)
    def closure(cfg):
        """all configurations reachable from cfg by a sequence of group operations"""
        out = {cfg}
        m = len(cfg)
        for i in range(m):
            for j in range(i + 2, m + 1):
                grp = cfg[i:j]
                S = sum(g[0] for g in grp)
                mx = max(g[3] for g in grp)
                a = j - i
                opts = []
                if mx + w(S) <= M:
                    opts.append((S, w(S), w(S) - 1, mx + w(S)))
                if allow_share:
                    for d in range(1, min(g[2] for g in grp) + 1):
                        if mx + d + a - 1 <= M:
                            opts.append((S, sum(g[1] for g in grp) - (a - 1) * d, d, mx + d + a - 1))
                for o in opts:
                    out |= closure(cfg[:i] + (o,) + cfg[j:])
        return frozenset(out)

    @lru_cache(maxsize=None)
    def best(state):
        res = 0
        start = state + ((1, 1, 0, -1),)          # newcomer: mx = -1 marks "not yet charged"
        for cfg in closure_new(start):
            fin = []
            ok = True
            for (s, c, sp, mx) in cfg:
                if mx == -1:
                    mx = 1                         # stayed a live singleton
                if mx > M:
                    ok = False; break
                fin.append((s, c, sp, mx))
            if ok and sum(f[1] for f in fin) <= L:
                res = max(res, 1 + best(tuple(fin)))
        return res

    def closure_new(cfg):
        # same as closure but treating the newcomer's mx=-1 as 0 inside merges
        @lru_cache(maxsize=None)
        def cl(c):
            out = {c}
            m = len(c)
            for i in range(m):
                for j in range(i + 2, m + 1):
                    grp = c[i:j]
                    S = sum(g[0] for g in grp)
                    mx = max(max(g[3], 0) for g in grp)
                    a = j - i
                    opts = []
                    if mx + w(S) <= M:
                        opts.append((S, w(S), w(S) - 1, mx + w(S)))
                    if allow_share:
                        for d in range(1, min(g[2] for g in grp) + 1):
                            if mx + d + a - 1 <= M:
                                opts.append((S, sum(g[1] for g in grp) - (a - 1) * d, d, mx + d + a - 1))
                    for o in opts:
                        out |= cl(c[:i] + (o,) + c[j:])
            return frozenset(out)
        return cl(cfg)
    return best(())

if __name__ == "__main__":
    lim = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    better = []
    cases = 0
    for L in range(2, lim + 1):
        row = []
        for M in range(2, lim + 1):
            if L * M > lim * lim * 0.8:
                continue
            a = N(L, M)
            f = brute_share(L, M, False)
            s = brute_share(L, M, True)
            cases += 1
            row.append((M, a, f, s))
            if s > f:
                better.append((L, M, f, s))
            assert f == a, (L, M, a, f)
        print("L", L, row, flush=True)
    print("cases", cases, "sharing strictly better in:", better)
