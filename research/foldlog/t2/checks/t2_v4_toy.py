#!/usr/bin/env python3
# Small-model check of the v4 relations and reader rules (research/foldlog/t2/DESIGN_V4.md,
# the revision made after reviews/v4_review1.md). It checks the relations themselves on toy
# parameters; there is no proof system here. It is not a proof and not a measurement.
import bisect, hashlib, itertools, random
from collections import Counter

NL, LB, W = 2, 4, 2          # two 4-bit limbs; the encoding keeps the first W symbols of a label
C = (1 << LB) - 1
CAP = 8                      # cells per T2 layer
SYM = (0, 1, 2, 15)          # toy alphabet: includes the padding symbol and the sentinel value

def enc(label):              # any non-empty tuple of symbols; truncating, zero-padded, not injective
    t = tuple(label[:W])
    return t + (0,) * (W - len(t))
def _h(label): return hashlib.sha256(b"L" + bytes(label)).digest()
def H(label): return int.from_bytes(_h(label)[:8], "little")
def towers(label):
    a = _h(label)[8] % 16
    return (a % 4, a)

# T1 cell = (A_0, A_1, lh, vh, epoch, seq, l_1, l_2); T2 cell = (l_1, l_2, epoch) with weight occ
def cell(label, vh, epoch, seq, limbs=None, lh=None, tw=None):
    return ((towers(label) if tw is None else tw) + (H(label) if lh is None else lh, vh, epoch, seq)
            + (enc(label) if limbs is None else limbs))
def lim(c): return c[6:8]
def pi(c): return c[6:8] + (c[4],)
def WF(c, label): return lim(c) == enc(label) and c[2] == H(label) and c[:2] == towers(label)

def nz(cnt): return {k: v for k, v in cnt.items() if v}
def class_eq(t1_in, t1_out, t2_in, t2_out, batch, t2_side=None):
    """t1_*, batch: lists of cells (weight 1). t2_*: lists of (cell, occ). t2_side: the batch cells
    whose image is added on the T2 class; None = the same cells as on the T1 class (one shared bit)."""
    lhs, rhs = Counter(), Counter()
    for c in t1_out: lhs[(0,) + c] += 1
    for x, o in t2_out: lhs[(1,) + x] += o
    for c in t1_in: rhs[(0,) + c] += 1
    for x, o in t2_in: rhs[(1,) + x] += o
    for c in batch: rhs[(0,) + c] += 1
    for c in (batch if t2_side is None else t2_side): rhs[(1,) + pi(c)] += 1
    return nz(lhs) == nz(rhs)

def pair_sat(l, n, P, both=True):
    """Constraints K5-K7 of PROOFS_V4.md over F_P: exists eq in {0,1}^NL such that eq_j (l_j - n_j) = 0,
    sum_j sigma_j (n_j - l_j - 1) is in [0, 2^LB), and (if both) sum_j sigma_j l_j is in [0, 2^LB)."""
    for eq in itertools.product((0, 1), repeat=NL):
        if any(eq[j] * (l[j] - n[j]) % P for j in range(NL)): continue
        p = [1]
        for j in range(NL): p.append(p[-1] * eq[j])
        sig = [p[j] - p[j + 1] for j in range(NL)]
        if sum(sig[j] * (n[j] - l[j] - 1) for j in range(NL)) % P >= (1 << LB): continue
        if both and sum(sig[j] * l[j] for j in range(NL)) % P >= (1 << LB): continue
        return True
    return False

def layer_sat(layer, boolean=True, P=97):
    """layer: CAP entries (key, epoch, occ). Sentinel, density, order and (optionally) occ^2 = occ."""
    for r, (k, _, o) in enumerate(layer):
        if boolean and (o * o - o) % P: return False
        if any((1 - o) * (kj - C) % P for kj in k): return False
        if r + 1 < len(layer):                       # the last cell has no successor
            k2, _, o2 = layer[r + 1]
            if o2 * (1 - o) % P: return False
            if not pair_sat(k, k2, P): return False
    return True

def pad_layer(xs):
    xs = sorted(xs)
    assert len(xs) <= CAP
    return [(x[:NL], x[NL], 1) for x in xs] + [((C,) * NL, 0, 0)] * (CAP - len(xs))

def read_layer(layer, r1, r2, a, b, bounds=True, strict_occ=True):
    T = len(layer)
    if bounds and not (0 <= r1 <= r2 + 1 <= T): return None
    get = (lambda r: layer[r]) if bounds else (lambda r: layer[r % T])
    if strict_occ:
        for r in range(max(r1 - 1, 0), min(r2 + 1, T - 1) + 1):
            if get(r)[2] not in (0, 1): return None
    if r1 != 0 and not (get(r1 - 1)[2] == 1 and get(r1 - 1)[0] < a): return None
    if r2 != T - 1 and get(r2 + 1)[2] == 1 and not get(r2 + 1)[0] > b: return None
    out = []
    for r in range(r1, r2 + 1):
        k, e, o = get(r)
        if o != 1 or not (a <= k <= b): return None
        out.append(k + (e,))
    return out

def honest_bounds(layer, a, b):
    ks = [k for k, _, o in layer if o == 1]
    return bisect.bisect_left(ks, a), bisect.bisect_right(ks, b) - 1

def main():
    rng = random.Random(5)
    keys_all = list(itertools.product(range(1 << LB), repeat=NL))
    # 1. order constraint, exhaustive over ALL field elements of F_37 (2^(LB+1) = 32 < 37), two limbs.
    #    Honest completeness is only claimed for limbs below 2^LB; soundness for every field element.
    P = 37
    allk = list(itertools.product(range(P), repeat=NL))
    unsound = sum(1 for l in allk for n in allk if pair_sat(l, n, P) and not l <= n)
    incomplete = sum(1 for l in keys_all for n in keys_all if l <= n and not pair_sat(l, n, P))
    print(f"order constraint (both checks) over F_37, all {len(allk) ** 2} pairs of field-valued keys: accepted but not ordered {unsound}; "
          f"ordered pairs with limbs < 2^LB that are rejected {incomplete}")
    diff_only = sum(1 for l in allk for n in allk if pair_sat(l, n, P, both=False) and not l <= n)
    print(f"difference check alone: accepted but not ordered {diff_only}  (limbs outside [0, 2^LB) are not excluded)")
    fa = sum(1 for l in keys_all for n in keys_all if pair_sat(l, n, 17) and not l <= n)
    print(f"both checks over F_17 (2^(LB+1) > p), limbs < 2^LB: accepted but not ordered {fa}")
    # 2. occupancy: field-valued occ in {0,1,2,3}, keys equal to the sentinel (the hard case)
    vals = (0, 1, 2, 3); n4 = 4
    acc_b = acc_nb = wrong_b = 0
    for occ in itertools.product(vals, repeat=n4):
        layer = [((C,) * NL, 1, o) for o in occ]
        is_prefix = all(o in (0, 1) for o in occ) and all(occ[i] >= occ[i + 1] for i in range(n4 - 1))
        s_b, s_nb = layer_sat(layer, True), layer_sat(layer, False)
        acc_b += s_b; acc_nb += s_nb; wrong_b += (s_b != is_prefix)
    print(f"occupancy, {len(vals) ** n4} assignments with occ in {{0,1,2,3}}: with occ^2=occ accepted {acc_b} (mismatches with 'boolean prefix' {wrong_b}); without it accepted {acc_nb}")
    # 3. the review's attack: two entries of a label whose limbs equal the sentinel, stored as one cell with occ = 2
    Ls = (C, C); e = 1
    b2 = [cell(Ls, 7, e, 0), cell(Ls, 8, e, 1)]
    forged = [((C, C), e, 2)] + [((C,) * NL, 0, 0)] * (CAP - 1)
    eq_ok = class_eq([], b2, [], [(k + (ep,), o) for k, ep, o in forged if o], b2)
    old_reader = read_layer(forged, 0, -1, (C, C), (C, C), strict_occ=False)
    print(f"occ=2 attack: weighted class equation holds {eq_ok}; constraints without occ^2=occ hold {layer_sat(forged, False)}; "
          f"a reader that tests occ==1 accepts the empty answer {old_reader == []} while the point lookup has {len(b2)} entries; "
          f"with occ^2=occ the table is accepted: {layer_sat(forged, True)}")
    # 4. neighbour rule with rank bounds, every (r1, r2) in an extended range
    universe = [t for k in (1, 2, 3) for t in itertools.product(SYM, repeat=k)]
    encs = sorted({enc(L) for L in universe})
    bad = acc = multi = 0
    for _ in range(80):
        layer = pad_layer([enc(rng.choice(universe)) + (1,) for _ in range(rng.randint(0, CAP))])
        a, b = sorted((rng.choice(encs), rng.choice(encs)))
        want = sorted(k + (ep,) for k, ep, o in layer if o and a <= k <= b)
        hr = honest_bounds(layer, a, b)
        if read_layer(layer, *hr, a, b) is None: bad += 1
        n_acc = 0
        for r1 in range(-2, CAP + 8):
            for r2 in range(-3, CAP + 8):
                got = read_layer(layer, r1, r2, a, b)
                if got is not None:
                    n_acc += 1; acc += 1
                    if sorted(got) != want: bad += 1
        multi += (n_acc != 1)
    print(f"neighbour rule, 80 random layers: accepted (r1, r2) choices {acc}, layers with other than exactly one {multi}, wrong answers or rejected honest {bad}")
    full = pad_layer([(0, k, 1) for k in range(CAP)])
    print("without the rank bounds, (r1, r2) = (T+5, T-1) on a full layer is accepted with an empty answer:",
          read_layer(full, CAP + 5, CAP - 1, (0, 5), (0, 7), bounds=False) == [], "| with bounds:",
          read_layer(full, CAP + 5, CAP - 1, (0, 5), (0, 7)) is not None)
    # 5. three epochs with a merge; junk cells; labels that share an encoding; every server choice of the label set
    seq = itertools.count()
    def sibling(L):
        return L + (0,) if len(L) < W else L[:W] + (rng.choice(SYM),)
    stats = Counter()
    last = None
    for trial in range(60):
        base = rng.sample(universe, 3)
        pool = base + [sibling(L) for L in base]
        t1 = [[], []]; t2 = [[], []]; truth = {}
        for ep in (1, 2, 3):
            batch = []
            for _ in range(2):
                L = rng.choice(pool); c = cell(L, rng.randrange(1000), ep, next(seq)); truth[c] = L; batch.append(c)
            if rng.random() < 0.4:
                L = rng.choice(universe); k = rng.randrange(3)
                c = (cell(L, 1, ep, next(seq), limbs=enc(rng.choice(universe))) if k == 0 else
                     cell(L, 1, ep, next(seq), lh=H(L) ^ 1) if k == 1 else
                     cell(L, 1, ep, next(seq), tw=((towers(L)[0] + 1) % 4, towers(L)[1])))
                truth[c] = L if any(WF(c, M) for M in universe) else None
                batch.append(c)
            if ep == 2:
                t1_in, t2_in = t1[0], t2[0]
                t1_out = t1[0] + batch; t2_out = t2[0] + [pi(c) for c in batch]
                t1 = [[], t1_out]; t2 = [[], t2_out]; rewritten = (0, 1)
            else:
                t1_in, t2_in = [], []
                t1_out = list(batch); t2_out = [pi(c) for c in batch]
                t1 = [t1_out, t1[1]]; t2 = [t2_out, t2[1]]; rewritten = (0,)
            stats["transitions"] += 1
            if not class_eq(t1_in, t1_out, [(x, 1) for x in t2_in], [(x, 1) for x in t2_out], batch): stats["class eq fail"] += 1
            if ep == 2: last = (t1_in, t1_out, t2_in, t2_out, batch)
            layers = [pad_layer(x) for x in t2]
            if not all(layer_sat(l) for l in layers): stats["T2 constraint fail"] += 1
            cells = [c for layer in t1 for c in layer]
            if Counter(pi(c) for c in cells) != Counter(x for layer in t2 for x in layer): stats["V1 fail"] += 1
            if any(x[NL] > ep - 1 for i, layer in enumerate(t2) if i not in rewritten for x in layer): stats["new cell in an unchanged layer"] += 1
            vis = {L: [c for c in cells if WF(c, L)] for L in universe}
            for _ in range(5):
                a, b = sorted((rng.choice(encs), rng.choice(encs)))
                S = [c for c in cells if a <= lim(c) <= b]
                D = Counter()
                for l in layers: D.update(read_layer(l, *honest_bounds(l, a, b), a, b))
                if D != Counter(pi(c) for c in S): stats["directory read != image of S"] += 1
                cand = [L for L in universe if a <= enc(L) <= b and vis[L]]
                junk = any(truth[c] is None for c in S)
                stats["queries"] += 1; stats["queries blocked by a junk cell"] += junk
                for m in range(len(cand) + 1):
                    for sub in itertools.combinations(cand, m):
                        ok = Counter(pi(c) for L in sub for c in vis[L]) == D
                        stats["label sets tried"] += 1
                        if ok and (junk or len(sub) != len(cand)): stats["accepted with a label missing or with junk present"] += 1
                        if not ok and not junk and len(sub) == len(cand): stats["honest answer rejected"] += 1
                for m in range(2, len(cand) + 1):       # lists that name some label more than once
                    for lst in itertools.combinations_with_replacement(cand, m):
                        if len(set(lst)) == len(lst): continue
                        stats["label lists with a repeat"] += 1
                        if Counter(pi(c) for L in lst for c in vis[L]) == D and set(lst) != set(cand):
                            stats["lists with a repeat that match D while a label is missing"] += 1
                stats["(label, range) pairs with entries"] += len(cand)
                if len({enc(L) for L in cand}) < len(cand): stats["queries with two labels sharing an encoding"] += 1
    for k in ("transitions", "class eq fail", "T2 constraint fail", "V1 fail", "new cell in an unchanged layer", "queries",
              "directory read != image of S", "queries blocked by a junk cell", "queries with two labels sharing an encoding",
              "(label, range) pairs with entries", "label sets tried", "accepted with a label missing or with junk present",
              "honest answer rejected", "label lists with a repeat", "lists with a repeat that match D while a label is missing"):
        print(f"  {k}: {stats[k]}")
    # 5b. the second review's attack: two labels with one encoding, one entry each in the same epoch;
    #     the server names one of them twice
    L1, L2 = (1, 2), (1, 2, 0)
    c1, c2 = cell(L1, 3, 5, 0), cell(L2, 4, 5, 1)
    Dd = Counter([pi(c1), pi(c2)])
    named = [L1, L1]
    got = Counter(pi(c) for L in named for c in [c1, c2] if WF(c, L))
    print(f"repeated-label attack: enc equal {enc(L1) == enc(L2)}; naming {named} matches the directory multiset {got == Dd}; "
          f"the reader's distinctness check rejects it: {len(set(named)) != len(named)}")
    # 6. forged transitions against the class-tagged equation (expected: all False)
    t1_in, t1_out, t2_in, t2_out, batch = last
    w = lambda xs: [(x, 1) for x in xs]
    c = t1_out[0]; x = t2_out[0]
    forged = {
        "drop a T1 cell": class_eq(t1_in, t1_out[1:], w(t2_in), w(t2_out), batch),
        "drop a T2 cell": class_eq(t1_in, t1_out, w(t2_in), w(t2_out[1:]), batch),
        "change a T2 cell's limbs": class_eq(t1_in, t1_out, w(t2_in), w([((x[0] + 1) % 16,) + x[1:]] + t2_out[1:]), batch),
        "change a T1 cell's limbs": class_eq(t1_in, [c[:6] + ((c[6] + 1) % 16, c[7])] + t1_out[1:], w(t2_in), w(t2_out), batch),
        "move a cell from T1 to T2": class_eq(t1_in, t1_out[1:], w(t2_in), w(t2_out + [pi(c)]), batch),
    }
    for k, v in forged.items(): print(f"class-tagged equation, one shared occupancy bit, accepts '{k}': {v}")
    bc = batch[0]
    print("with separate selector bits for the two batch terms, 'a batch cell enters T1 but not T2' is accepted:",
          class_eq(t1_in, t1_out, w(t2_in), w([y for y in t2_out if y != pi(bc)] + [pi(bc)] * (t2_out.count(pi(bc)) - 1)),
                   batch, t2_side=batch[1:]))

if __name__ == "__main__":
    main()
