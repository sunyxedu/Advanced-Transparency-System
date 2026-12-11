#!/usr/bin/env python3
# Small-model check of the rank-addressed ledger index (research/foldlog/rankidx/DESIGN.md).
# It models the RELATIONS (R1 content conservation, R2 table = sorted witness, R3 witness constraints)
# and the three reader rules on toy parameters, with an untrusted server that chooses placements.
# No proof system, no hashes inside proofs. Not a proof, not a measurement.
import itertools, random
from collections import Counter, defaultdict

C_SEG, C_H, CSEG = 5, 3, 2      # public odd constants (segment step, head offset), cells per segment group c
MOD = 1 << 6                    # toy address space
def base(k): return k % MOD
def a_seg(k, j): return (base(k) + j * C_SEG) % MOD
def a_head(k): return (base(k) + C_H) % MOD

# ---- honest placement of one layer: triples -> cells (addr, k, p, e, s) ----
def place(triples):
    cells = []
    by = defaultdict(list)
    for k, p, e in triples: by[k].append((p, e))
    for k, lst in by.items():
        lst.sort()
        n = len(lst)
        for r, (p, e) in enumerate(lst):
            if r == n - 1: cells.append((a_head(k), k, p, e, n))
            else: cells.append((a_seg(k, r // CSEG), k, p, e, 0))
    return cells

# ---- R3: is this cell multiset a valid layer? (what the sorted-witness constraints accept) ----
def layer_valid(cells):
    """Sort by (k, p) as the witness table would be; check order, rank, tail and address rules."""
    w = sorted(cells, key=lambda c: (c[1], c[2]))
    for i in range(len(w) - 1):
        u, v = w[i], w[i + 1]
        if not ((u[1] == v[1] and v[2] > u[2]) or v[1] > u[1]): return False   # strict order: no duplicate (k, p)
    rank = 0
    for i, c in enumerate(w):
        last = (i == len(w) - 1) or (w[i + 1][1] != c[1])
        want_s = rank + 1 if last else 0
        want_addr = a_head(c[1]) if last else a_seg(c[1], rank // CSEG)
        if c[4] != want_s or c[0] != want_addr: return False
        rank = 0 if last else rank + 1
    return True

def r1(old_layers, new_layers, X):
    f = lambda cs: Counter((c[1], c[2], c[3]) for c in cs)
    lhs = Counter(); rhs = Counter(X)
    for L in new_layers: lhs += f(L)
    for L in old_layers: rhs += f(L)
    return lhs == rhs

# ---- readers: they see, per address, the cells of every layer at that address ----
def probe(layers, addr): return [[c for c in L if c[0] == addr] for L in layers]

def read_latest(layers, pending, k, leaf_ok):
    cand = [(p, e) for kk, p, e in pending if kk == k]
    for cells in probe(layers, a_head(k)):
        cand += [(c[2], c[3]) for c in cells if c[1] == k and c[4] > 0]
    for p, e in sorted(cand, reverse=True):
        if leaf_ok(p): return (p, e)
        return "walk"                      # top candidate is another label's leaf: the reader must walk back (history read)
    return None

def read_history(layers, pending, k):
    heads = [[c for c in cells if c[1] == k and c[4] > 0] for cells in probe(layers, a_head(k))]
    out = [(p, e) for kk, p, e in pending if kk == k]
    need = 0
    for h in heads:
        if len(h) > 1: return None
        if h: need = max(need, -(-(h[0][4] - 1) // CSEG))
    got = [[] for _ in layers]
    for j in range(need):
        for i, cells in enumerate(probe(layers, a_seg(k, j))):
            got[i] += [c for c in cells if c[1] == k and c[4] == 0]
    for i, h in enumerate(heads):
        s = h[0][4] if h else 0
        if len(got[i]) != max(s - 1, 0): return None
        out += [(c[2], c[3]) for c in got[i]] + [(c[2], c[3]) for c in h]
    return sorted(out)

def main():
    rng = random.Random(11)
    # 1. honest placements are valid; every single-field mutation of one cell, and every drop/duplicate, is rejected
    mut_total = mut_acc = 0
    for _ in range(300):
        triples = [(rng.randrange(4), p, 1 + p // 3) for p in rng.sample(range(40), rng.randint(1, 9))]
        cells = place(triples)
        assert layer_valid(cells)
        for i, c in enumerate(cells):
            for f, vals in ((0, range(MOD)), (4, range(0, 12))):
                for v in vals:
                    if v == c[f]: continue
                    m = list(cells); m[i] = c[:f] + (v,) + c[f + 1:]
                    mut_total += 1; mut_acc += layer_valid(m)
    print(f"placement rule: {mut_total} single-cell mutations of address or s, accepted by the witness constraints: {mut_acc}")
    # 2. exhaustive: for small triple sets, the ONLY valid (addr, s) assignment is the honest one
    uniq_bad = tried = 0
    for n in (1, 2, 3):
        for ks in itertools.product(range(2), repeat=n):
            triples = [(ks[i], 10 + i, 1) for i in range(n)]
            honest = sorted(place(triples))
            for addrs in itertools.product(range(0, MOD, 1), repeat=n) if n <= 2 else [None]:
                if addrs is None: break
                for ss in itertools.product(range(0, n + 2), repeat=n):
                    cand = sorted((addrs[i],) + triples[i] + (ss[i],) for i in range(n))
                    tried += 1
                    if layer_valid(cand) and cand != honest: uniq_bad += 1
    print(f"uniqueness: {tried} server-chosen (address, s) assignments for <=2 triples; valid but different from the honest placement: {uniq_bad}")
    # 3. multi-epoch runs with flushes into two layers; readers vs ground truth
    stats = Counter()
    for trial in range(200):
        labels = [rng.randrange(1000) for _ in range(4)]
        tag = {L: L % 3 for L in labels}                    # short tags collide on purpose
        layers = [[], []]; pending = []; truth = []; leaf = {}; pos = 0
        for ep in range(1, 9):
            ups = sorted(rng.choices(labels, k=rng.randint(0, 3)), key=lambda L: tag[L])
            for L in ups:
                t = (tag[L], pos, ep); pending.append(t); truth.append(t); leaf[pos] = L; pos += 1
            if ep % 2 == 0 and pending:                     # flush
                X = list(pending)
                old = [list(layers[0]), list(layers[1])]
                if ep % 4 == 0:                             # merge level 0 and X into level 1
                    allt = [(c[1], c[2], c[3]) for L in layers for c in L] + X
                    new = [[], place(allt)]
                else:
                    new = [place([(c[1], c[2], c[3]) for c in layers[0]] + X), layers[1]]
                stats["flushes"] += 1
                if not r1(old, new, X): stats["R1 fail"] += 1
                if not all(layer_valid(L) for L in new): stats["R3 fail"] += 1
                layers = new; pending = []
            for L in set(labels):
                k = tag[L]
                want_all = sorted((p, e) for kk, p, e in truth if kk == k)
                got = read_history(layers, pending, k)
                stats["history reads"] += 1
                if got != want_all: stats["history mismatch"] += 1
                mine = [(p, e) for p, e in want_all if leaf[p] == L]
                lat = read_latest(layers, pending, k, lambda p: leaf[p] == L)
                stats["latest reads"] += 1
                if lat == "walk":
                    stats["latest needs a walk (tag collision)"] += 1
                    lat = max(mine) if mine else None
                if lat != (max(mine) if mine else None): stats["latest mismatch"] += 1
    for k in ("flushes", "R1 fail", "R3 fail", "history reads", "history mismatch", "latest reads", "latest mismatch", "latest needs a walk (tag collision)"):
        print(f"  {k}: {stats[k]}")
    # 4. forged flushes: must fail R1 or R3
    triples = [(1, 3, 1), (1, 7, 2), (1, 9, 2), (2, 4, 1)]
    good = place(triples)
    forged = {
        "drop the newest entry of a label and fix s": place(triples[:2] + triples[3:]),
        "hide an entry at another label's address": [((c[0] + 1) % MOD,) + c[1:] if c[2] == 7 else c for c in good],
        "mark an older entry as the tail": [c[:4] + (3,) if c[2] == 3 else (c[:4] + (0,) if c[2] == 9 else c) for c in good],
        "two tails for one label": [c[:4] + (1,) if c[2] == 7 else c for c in good],
        "tail with s too small": [c[:4] + (2,) if c[2] == 9 else c for c in good],
        "duplicate an entry": place(triples) + [good[0]],
    }
    for name, cells in forged.items():
        print(f"forged '{name}': R1 holds {r1([[]], [cells], triples)}, R3 holds {layer_valid(cells)}")

if __name__ == "__main__":
    main()
