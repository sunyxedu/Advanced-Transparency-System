# Written by the independent reviewer of the ledger layer (2026-12-01).
# Exhaustive check of the visible-sequence definition (spec 8.2) against goals L2 / ordering, on an abstract model:
# blocks 0..NB-1, epochs 1..T, every block s has a first valid seal at epoch e(s) in {1..T, inf}; an ordinary entry may exist in
# every (block, epoch).  Independent of ledger.rs and of ledger_oracle.
import itertools, sys
NB, T = int(sys.argv[1]), int(sys.argv[2]); INF = 10**9
def sets(b):
    yes, no = [], []
    def ask(s):
        (yes if s < b else no).append(s); return s < b
    if ask(0):
        k = 1
        while ask((1 << k) - 1): k += 1
        lo, hi = (1 << (k - 1)) - 1, (1 << k) - 1
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if ask(mid): lo = mid
            else: hi = mid
    return yes, no
S = [sets(b) for b in range(NB + 1)]
def visible(e, t):
    """sorted visible sequence at cut-off t: list of (block, kind, epoch); kind 0 = ordinary entry of that block and epoch, 1 = seal of block"""
    et = [x if x <= t else INF for x in e] + [INF] * 64
    out = []
    for b in range(NB + 1):
        plus, minus = S[b]
        if any(et[s] == INF for s in plus): continue
        start = max([et[s] for s in plus], default=0); end = min([et[s] for s in minus], default=INF)
        if start > end: continue
        for eps in range(1, t + 1):
            if start <= eps <= end: out.append((b, 0, eps))
        if b > 0 and et[b - 1] == start: out.append((b - 1, 1, et[b - 1]))
    out.sort()
    return out
bad = 0; n = 0
for e in itertools.product(list(range(1, T + 1)) + [INF], repeat=NB):
    n += 1
    seqs = [visible(e, t) for t in range(0, T + 1)]
    for t in range(1, T + 1):
        cur, prev = seqs[t], seqs[t - 1]
        # prefix property, and exactly the entries with epoch <= t-1
        if cur[:len(prev)] != prev or [x for x in cur if x[2] <= t - 1] != prev or any(x[2] != t for x in cur[len(prev):]):
            bad += 1
            if bad < 5: print("VIOLATION e=", e, "t=", t, "prev=", prev, "cur=", cur)
        if any(cur[i][2] > cur[i + 1][2] for i in range(len(cur) - 1)):
            bad += 1
            if bad < 5: print("EPOCH ORDER e=", e, "t=", t, cur)
print("model check: blocks 0..%d, epochs 1..%d: %d seal-time assignments, violations of the prefix / exact-restriction / epoch-order properties: %d" % (NB - 1, T, n, bad))
