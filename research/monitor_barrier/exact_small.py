"""Exhaustive optimum over ALL merge schedules for small budgets, against the nested recursion.

Step = one entry arrives, then any merges happen; a run is "live" if it exists after a step.
  L : sum of w(size) over live runs, after every step
  M : per entry, sum of w(size) over the live runs that ever contained it
contiguous=True  : only time-adjacent runs may merge (chronological forests)
contiguous=False : any subset of runs may merge
"""
import sys
from functools import lru_cache
from itertools import combinations
sys.setrecursionlimit(1000000)

def w(s):
    return (s - 1).bit_length() + 1

def brute(L, M, contiguous):
    @lru_cache(maxsize=None)
    def best(state):
        # state: tuple of live runs (size, max_paid_inside), time order if contiguous else sorted
        res = 0
        runs = state + ((1, 0),)                       # the arriving entry, not yet live
        m = len(runs)
        def finish(cfg):
            # cfg: tuple of runs after merges; charge the newcomer if it stayed a singleton
            out = []
            for (s, mx, fresh) in cfg:
                if fresh:                              # run created in this step: everyone inside pays w(s)
                    mx = mx + w(s)
                if mx > M:
                    return None
                out.append((s, mx))
            if sum(w(s) for s, _ in out) > L:
                return None
            return tuple(out) if contiguous else tuple(sorted(out))
        cands = set()
        if contiguous:
            # partitions of the sequence into consecutive groups
            def rec(i, acc):
                if i == m:
                    cands.add(tuple(acc)); return
                for j in range(i + 1, m + 1):
                    grp = runs[i:j]
                    if j - i == 1:
                        s, mx = grp[0]
                        acc.append((s, mx, i == m - 1))   # untouched old run, or newcomer singleton (fresh)
                    else:
                        acc.append((sum(g[0] for g in grp), max(g[1] for g in grp), True))
                    rec(j, acc)
                    acc.pop()
            rec(0, [])
        else:
            idx = list(range(m))
            def rec(rem, acc):
                if not rem:
                    cands.add(tuple(sorted(acc))); return
                first = rem[0]
                rest = rem[1:]
                for k in range(0, len(rest) + 1):
                    for sub in combinations(rest, k):
                        grp = [runs[first]] + [runs[i] for i in sub]
                        left = [i for i in rest if i not in sub]
                        if len(grp) == 1:
                            acc.append((grp[0][0], grp[0][1], first == m - 1))
                        else:
                            acc.append((sum(g[0] for g in grp), max(g[1] for g in grp), True))
                        rec(left, acc)
                        acc.pop()
            rec(idx, [])
        for cfg in cands:
            nxt = finish(cfg)
            if nxt is not None:
                res = max(res, 1 + best(nxt))
        return res
    return best(())

@lru_cache(maxsize=None)
def N(L, M):
    if L < 1 or M < 1:
        return 0
    best = 1 + N(L - 1, M)
    for c in range(2, min(L, M) + 1):
        m = min(N(L, M - c) + 1, 1 << (c - 1))
        if m >= 2:
            best = max(best, m + N(L - c, M))
    return best

if __name__ == "__main__":
    lim = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    bad = 0
    for L in range(1, lim + 1):
        row = []
        for M in range(1, lim + 1):
            a, b = N(L, M), brute(L, M, True)
            c = brute(L, M, False) if L + M <= lim + 3 else None
            row.append((a, b, c))
            bad += (a != b) or (c is not None and c != b)
        print("L", L, row, flush=True)
    print("mismatches:", bad)
